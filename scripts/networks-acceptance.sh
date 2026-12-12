#!/usr/bin/env bash
# End-to-end acceptance of stack networks across simulated hosts, NATs and
# a relay: one host, arson-1, is real, with the generated
# arsonist-stack-network.service and arsonist-mesh.service and stack units
# booting Firecracker VMs, all under systemd; the others run `arsonist mesh
# run` as processes with stand-ins for their members, as
# mesh-netns-test.sh's hosts do. The relay is an iroh relay built from the
# iroh fork arsonist pins (networks-acceptance-relay.sh), its TLS
# certificate issued by an OpenBao dev server's PKI engine. Run it as root
# on a Linux host with /dev/kvm, from a checkout, with arsonist, a static
# arsonist-init and the relay built:
#
#   cargo build --release -p arsonist
#   cargo build --release -p arsonist-init --target x86_64-unknown-linux-musl
#   scripts/networks-acceptance-relay.sh                  (as yourself)
#   sudo scripts/networks-acceptance.sh [--keep] [--arsonist PATH] [--init PATH]
#                                       [--relay PATH] [PHASE...]
#
# PHASE is setup, test or cleanup; all three by default, cleanup also when
# a phase fails unless --keep is given. ACC_TESTS names the tests to run,
# in order (see its default at the end); test_wireguard_throughput only
# takes figures: from a VM on arson-1 both ways, in ACC_ROUNDS (2) rounds
# alternating WireGuard and the carriage, and between process hosts with
# members at their network's MTU and at 1500 bytes. ACC_SAVE names a
# directory to copy the logs and results to.
#
# Everything runs in network namespaces named arsacc-*, and nothing in the
# host's own: no interface, route, nft rule or sysctl there changes.
#
#   arsacc-inet   the internet: routes between the LAN, the relay and the
#                 NATs' public sides; a server on its 12.0.0.1 (7777/tcp
#                 and udp answer, 7778/tcp takes bulk TCP) for egress
#   arsacc-lan    a LAN: bridge br0 11.1.0.254/24 with MTU 9000, routed to
#                 the internet over wan 11.0.10.2/30 with MTU 1500
#   arsacc-h1     arson-1, the real host: eth0 11.1.0.1/24 on the LAN
#   arsacc-h2     arson-2: eth0 11.1.0.2/24 on the LAN; members u2 and v2
#   arsacc-h7     arson-7: eth0 11.1.0.7/24 on the LAN; member u7
#   arsacc-relay  the relay, https://12.0.0.10 (443/tcp, 80/tcp, 7842/udp)
#   arsacc-bao    the OpenBao dev server, on its own loopback alone
#   arsacc-natN   for N 3 to 6, a NAT router: wan 13.0.N.2/24 public,
#                 lan 192.168.N.1/24; 3 and 4 map each inside address and
#                 port to one outside port whatever the destination (nft
#                 masquerade), 5 and 6 to a new one per destination
#                 (masquerade fully-random); all drop unsolicited inbound
#   arsacc-hN     arson-N behind arsacc-natN: eth0 192.168.N.2/24; member uN
#   arsacc-uN, arsacc-v2
#                 member stand-ins: eth0 172.31.0.2/30 (v2: .6/30) on their
#                 host's arsvc0 (arsvc1), with routes at their host's
#                 network MTU; where that exceeds 1500 (the LAN's hosts'),
#                 eth0 and the tap carry it too and the default and link
#                 routes keep 1500, as a member's guest and tap do
#
#   fdb     10.77.0.0/24 direct  arson-1 .0/28, arson-2 .16/28
#   eim     10.81.0.0/24 direct  arson-1 .0/28, arson-3 .48/28, arson-4 .64/28
#   sym     10.82.0.0/24 direct  arson-5 .80/28, arson-6 .96/28
#   symany  10.83.0.0/24 any     arson-5 .80/28, arson-6 .96/28
#   lan     10.84.0.0/24 any     arson-1 .0/28, arson-2 .16/28, arson-7 .112/28
#
# Every host lists the relay with relay_ca the OpenBao CA. Only the LAN's
# hosts list each other's addresses; the NATed hosts meet the others
# through the relay alone. On the LAN, arson-1's pairs with arson-2 and
# arson-7 carry more than 1472 bytes and move into kernel WireGuard; its
# pairs through the 1500-byte router stay on the iroh carriage.
#
# systemd: one systemd serves every simulated host, so arson-1 alone is
# real. Its units, those `arsonist install --print` and `stack up` write,
# go to /run/systemd/system, never /etc: `stack up` and `stack down` run
# in a mount namespace of their own with /run/systemd/system bound over
# /etc/systemd/system, and a systemctl that enables and disables with
# --runtime. Drop-ins in /run/systemd/system give arsonist-mesh.service,
# arsonist-stack-network.service and arsonist-stack@.service
# NetworkNamespacePath=/run/netns/arsacc-h1 and refuse to start anywhere
# else. Images are pulled from the host's namespace, since nothing in the
# namespaces reaches the internet, then `stack up` inside finds them
# converted, as stack-acceptance.sh does.
#
# State, configuration, binaries, keys, certificates and logs live under
# ACC_ROOT (/var/tmp/arsonist-acc-net). Setup takes a snapshot of the host
# (stack-acceptance-host.py snapshot); cleanup removes everything the run
# made and compares a second snapshot with it. SIGINT, SIGTERM or SIGHUP
# stop the test running and everything it started, then clean up.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/.." && pwd)
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

keep=0
arsonist_src=
init_src=
relay_src=
phases=()
while [ $# -gt 0 ]; do
    case "$1" in
    --keep) keep=1 ;;
    --arsonist) arsonist_src=$2; shift ;;
    --init) init_src=$2; shift ;;
    --relay) relay_src=$2; shift ;;
    setup | test | cleanup) phases+=("$1") ;;
    *) echo "usage: $0 [--keep] [--arsonist PATH] [--init PATH] [--relay PATH] [setup|test|cleanup]..." >&2; exit 2 ;;
    esac
    shift
done
[ ${#phases[@]} -gt 0 ] || phases=(setup test cleanup)

ACC_ROOT=${ACC_ROOT:-/var/tmp/arsonist-acc-net}
bin=$ACC_ROOT/bin/arsonist
work=$ACC_ROOT/work
results=$work/results.txt
stackdir=$ACC_ROOT/stack
pki=$ACC_ROOT/pki
shim=$ACC_ROOT/shim
unitdir=/run/systemd/system
dropin=arsacc-netns.conf
systemd_units=(arsonist-mesh.service arsonist-stack-network.service arsonist-stack@.service)
namespaces=(inet lan relay bao h1 h2 h3 h4 h5 h6 h7 nat3 nat4 nat5 nat6 u2 v2 u3 u4 u5 u6 u7)
probe=$here/mesh-netns-probe.py

# As stack-acceptance.sh pins them.
KERNEL=${ACC_KERNEL:-ghcr.io/necessary-nu/arsonist-kernel@sha256:32225371504046c4b38b0c36adfdc4e4ceb0d346f4c9386cb1f7747987cdac82}
PY=docker.io/library/python:3.13-alpine@sha256:758d04216452bb905dc25d2c34792b88c111eb4306b754a4cabb655293fca8a5
# The official release, and the SHA-256 its checksums.txt publishes.
BAO_VERSION=2.7.3
BAO_SHA256=131df9a21cf3dd2dff47107110b369c9974cbdaa482bcbc723b81b3403c68ecd
BAO_TOKEN=arsacc-root

RELAY=12.0.0.10
RELAY_URL=https://$RELAY
LAN_MTU=9000
FAKE_DIGEST=sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef

# ns NAME CMD...: CMD in arsacc-NAME, with a sysfs of that namespace.
ns() {
    local name=$1
    shift
    ip netns exec "arsacc-$name" "$@"
}
# h1 CMD...: CMD in arsacc-h1 with the host's own mounts, as systemd runs
# arson-1's units there.
h1() { nsenter --net=/run/netns/arsacc-h1 -- "$@"; }
conf() { echo "$ACC_ROOT/h$1/config.toml"; }
state() { echo "$ACC_ROOT/h$1/state"; }
# ars N ARG...: arsonist on host N.
ars() {
    local n=$1
    shift
    if [ "$n" = 1 ]; then h1 "$bin" --config "$(conf 1)" "$@"; else ns "h$n" "$bin" --config "$(conf "$n")" "$@"; fi
}
# h1_stack ARG...: `arsonist stack ARG...` on arson-1, whose unit files land
# in /run/systemd/system and whose enabling is for this boot only.
h1_stack() {
    h1 unshare --mount --propagation private -- sh -c \
        'mount --bind /run/systemd/system /etc/systemd/system && exec "$@"' sh \
        env PATH="$shim:$PATH" "$bin" --config "$(conf 1)" stack "$@"
}
# Pulls reach the registries from the host's own namespace.
ars_pull() { "$bin" --config "$(conf 1)" "$@"; }
helper() { python3 -I "$here/networks-acceptance.py" "$@"; }
host_py() { python3 -I "$here/stack-acceptance-host.py" "$@"; }
now() { date +%s.%N; }
g() { grep "$@" || true; }
log() { printf '\n== %s\n' "$*"; }

pass() { printf 'PASS  %s\n' "$1" | tee -a "$results"; }
fail() { printf 'FAIL  %s: %s\n' "$1" "$2" | tee -a "$results"; }
finding() { printf 'NOTE  %s\n' "$*" | tee -a "$results"; }
# check WHAT CMD...: CMD succeeds; $detail says why not.
check() {
    local what=$1
    shift
    if "$@"; then pass "$what"; else fail "$what" "${detail:-check failed}"; fi
    detail=
}
# expect WHAT PATTERN CMD...: CMD's output matches PATTERN.
expect() {
    local what=$1 pattern=$2 out
    shift 2
    out=$("$@" 2>&1) || true
    if grep -qE -- "$pattern" <<<"$out"; then
        pass "$what ($(grep -E -m1 -- "$pattern" <<<"$out" | cut -c1-200))"
    else
        fail "$what" "got $(tr '\n' ';' <<<"$out" | cut -c1-400)"
    fi
}
wait_until() {
    local deadline=$((SECONDS + $1))
    shift
    until "$@" >/dev/null 2>&1; do
        [ "$SECONDS" -lt "$deadline" ] || return 1
        sleep 0.5
    done
}
# soon WHAT SECONDS CMD...: CMD succeeds within SECONDS.
soon() {
    local what=$1 start=$SECONDS
    shift
    if wait_until "$@"; then pass "$what (after $((SECONDS - start)) s)"; else fail "$what" "not within $1 s"; fi
}

# The mesh status of host N and what it says of PEER.
status_file() { echo "$(state "$1")/mesh/status.json"; }
field() { helper peer "$(status_file "$1")" "$2" "$3"; }
connected() { [ "$(field "$1" "$2" state)" = '"connected"' ]; }
disconnected() { ! connected "$@"; }
path_is() { connected "$1" "$2" && [ "$(field "$1" "$2" path)" = "\"$3\"" ]; }
dropped() { helper dropped "$(status_file "$1")" "$2" "$3"; }
counted() { [ "$(dropped "$@")" -gt 0 ] 2>/dev/null; }
entry() { helper entry "$(state "$1")/mesh/directory.json" "$2" "$3" "$4"; }
entry_is() { [ "$(entry "$1" "$2" "$3" "$4")" = "$5" ]; }
# status_of N PEER: the lines of host N's `mesh status` about PEER.
status_of() { ars "$1" mesh status | awk -v p="$2 " 'index($0, p) == 1 { on = 1 } /^$/ { on = 0 } on'; }
# checked N NETWORK: `mesh check NETWORK` on host N, with its exit
# status, into a file the pair lines are read from.
checked() {
    local out=$work/check-h$1-$2.txt rc=0
    ars "$1" mesh check "$2" >"$out" 2>&1 || rc=$?
    echo "exit $rc" >>"$out"
    sed "s/^/INFO  h$1 mesh check $2| /" "$out" | tee -a "$results"
}
pair_line() { grep -E "^  $3  " "$work/check-h$1-$2.txt"; }
check_exit() { tail -1 "$work/check-h$1-$2.txt"; }
# send N ARG...: mesh-netns-probe.py send from stand-in N (u2, v2, u3...).
send() {
    local n=$1
    shift
    ns "$n" python3 -I "$probe" send "$@"
}
mesh_log() { if [ "$1" = 1 ]; then journalctl --no-pager -q -o cat -u arsonist-mesh.service --since "@$(cat "$work/unit.since")"; else cat "$work/h$1.mesh.log"; fi; }
nft_links() { if [ "$1" = 1 ]; then h1 nft list chain ip arsonist_stacks network_links; else ns "h$1" nft list chain ip arsonist_stacks network_links; fi 2>/dev/null; }
linked() { nft_links "$1" | grep -q "ip daddr $2 "; }

# Mesh processes of the simulated hosts other than arson-1.
start_mesh() {
    local n=$1 config=${2:-$(conf "$1")} name=${3:-h$1}
    ip netns exec "arsacc-h$n" "$bin" --config "$config" mesh run >>"$work/$name.mesh.log" 2>&1 &
    echo $! >"$work/$name.mesh.pid"
}
stop_mesh() {
    local name=${2:-h$1} pid
    pid=$(cat "$work/$name.mesh.pid" 2>/dev/null) || return 0
    kill "-${3:-TERM}" "$pid" 2>/dev/null || true
    for _ in $(seq 100); do kill -0 "$pid" 2>/dev/null || break; sleep 0.1; done
    rm -f "$work/$name.mesh.pid"
}

find_arsonist() {
    local p
    for p in "$arsonist_src" "$repo/target/release/arsonist" \
        "$repo/target/x86_64-unknown-linux-gnu/release/arsonist" \
        "$repo/target/x86_64-unknown-linux-musl/release/arsonist"; do
        [ -n "$p" ] && [ -x "$p" ] && { echo "$p"; return; }
    done
    echo "no arsonist under $repo/target; build one (see the header) or pass --arsonist" >&2
    exit 1
}
find_init() {
    local p
    for p in "$init_src" "$repo/target/x86_64-unknown-linux-musl/release/arsonist-init" \
        "$(dirname "$1")/arsonist-init"; do
        [ -n "$p" ] && [ -x "$p" ] && { echo "$p"; return; }
    done
    echo "no static arsonist-init; build it (see the header) or pass --init" >&2
    exit 1
}

# fetch URL SHA256 FILE: downloads URL into FILE unless it holds SHA256.
fetch() {
    if [ ! -f "$3" ] || ! echo "$2  $3" | sha256sum -c --quiet - 2>/dev/null; then
        curl -fsSL -o "$3" "$1"
    fi
    echo "$2  $3" | sha256sum -c --quiet -
}

install_binaries() {
    local src init relay version sha dir published
    src=$(find_arsonist)
    init=$(find_init "$src")
    if file -L "$init" | grep -q interpreter; then
        echo "$init is dynamically linked; a guest's init must be static" >&2
        exit 1
    fi
    relay=${relay_src:-$repo/target/acc-net/iroh-relay}
    [ -x "$relay" ] || { echo "no relay at $relay; run scripts/networks-acceptance-relay.sh as yourself" >&2; exit 1; }
    mkdir -p "$ACC_ROOT/bin" "$ACC_ROOT/download"
    install -m 0755 "$src" "$bin"
    install -m 0755 "$init" "$ACC_ROOT/bin/arsonist-init"
    install -m 0755 "$relay" "$ACC_ROOT/bin/iroh-relay"
    cp "$(dirname "$relay")/iroh-relay.rev" "$ACC_ROOT/bin/iroh-relay.rev" 2>/dev/null || true
    version=$(sed -n 's/^pub const VERSION: &str = "\(.*\)";/\1/p' "$repo/src/firecracker.rs")
    sha=$(sed -n 's/^const SHA256: &str = "\(.*\)";/\1/p' "$repo/src/firecracker.rs")
    fetch "https://github.com/firecracker-microvm/firecracker/releases/download/$version/firecracker-$version-x86_64.tgz" \
        "$sha" "$ACC_ROOT/download/firecracker.tgz"
    dir=release-$version-x86_64
    tar -xzf "$ACC_ROOT/download/firecracker.tgz" -C "$ACC_ROOT/download" "$dir/firecracker-$version-x86_64" "$dir/jailer-$version-x86_64"
    install -m 0755 "$ACC_ROOT/download/$dir/firecracker-$version-x86_64" "$ACC_ROOT/bin/firecracker"
    install -m 0755 "$ACC_ROOT/download/$dir/jailer-$version-x86_64" "$ACC_ROOT/bin/jailer"
    local base=https://github.com/openbao/openbao/releases/download/v$BAO_VERSION
    fetch "$base/openbao_${BAO_VERSION}_linux_amd64.tar.gz" "$BAO_SHA256" "$ACC_ROOT/download/openbao.tar.gz"
    published=$(curl -fsSL "$base/checksums.txt" | awk -v f="openbao_${BAO_VERSION}_linux_amd64.tar.gz" '$2 == f {print $1}') || true
    if [ "$published" = "$BAO_SHA256" ]; then
        echo "openbao $BAO_VERSION: the download matches the SHA-256 its checksums.txt publishes" | tee "$ACC_ROOT/download/openbao.verified"
    else
        echo "openbao $BAO_VERSION: checksums.txt gives '${published:-nothing}', not the pinned $BAO_SHA256" >&2
        exit 1
    fi
    mkdir -p "$ACC_ROOT/download/openbao"
    tar -xzf "$ACC_ROOT/download/openbao.tar.gz" -C "$ACC_ROOT/download/openbao" bao
    install -m 0755 "$ACC_ROOT/download/openbao/bao" "$ACC_ROOT/bin/bao"
}

mkns() {
    ip netns add "arsacc-$1"
    ns "$1" sh -c 'ip link set lo up; for c in all default; do echo 0 >/proc/sys/net/ipv4/conf/$c/rp_filter; done'
}
# veth A DEV_A ADDR_A B DEV_B ADDR_B [MTU]: a pair made inside A, never in
# the host's namespace. ADDR "-" for none.
veth() {
    local mtu=${7:-1500}
    ip -n "arsacc-$1" link add "$2" type veth peer name "$5" netns "arsacc-$4"
    ip -n "arsacc-$1" link set "$2" mtu "$mtu"
    ip -n "arsacc-$4" link set "$5" mtu "$mtu"
    [ "$3" = - ] || ip -n "arsacc-$1" addr add "$3" dev "$2"
    [ "$6" = - ] || ip -n "arsacc-$4" addr add "$6" dev "$5"
    ip -n "arsacc-$1" link set "$2" up
    ip -n "arsacc-$4" link set "$5" up
}
forwarding() { ns "$1" sh -c 'echo 1 >/proc/sys/net/ipv4/ip_forward'; }

# nat N MASQUERADE: arsacc-natN in front of arsacc-hN.
nat() {
    local n=$1
    veth inet "n$n" "13.0.$n.1/24" "nat$n" wan "13.0.$n.2/24"
    veth "nat$n" lan "192.168.$n.1/24" "h$n" eth0 "192.168.$n.2/24"
    ip -n "arsacc-nat$n" route add default via "13.0.$n.1"
    ip -n "arsacc-h$n" route add default via "192.168.$n.1"
    forwarding "nat$n"
    # Unsolicited inbound is dropped before conntrack confirms it, so it
    # leaves no entry behind that could take the port a hole punch needs.
    ns "nat$n" nft -f - <<EOF
table ip arsacc_nat {
  chain postrouting {
    type nat hook postrouting priority srcnat; policy accept;
    oifname "wan" $2
  }
  chain input {
    type filter hook input priority filter; policy drop;
    ct state established,related accept
    iifname { "lo", "lan" } accept
  }
  chain forward {
    type filter hook forward priority filter; policy drop;
    ct state established,related accept
    iifname "lan" oifname "wan" accept
  }
}
EOF
}

setup_namespaces() {
    local n
    for n in "${namespaces[@]}"; do mkns "$n"; done
    forwarding inet
    forwarding lan
    # The LAN, jumbo-framed, and its router's narrower way out.
    ip -n arsacc-lan link add br0 type bridge
    for n in 1 2 7; do
        veth lan "p$n" - "h$n" eth0 "11.1.0.$n/24" "$LAN_MTU"
        ip -n arsacc-lan link set "p$n" master br0
    done
    ip -n arsacc-lan link set br0 mtu "$LAN_MTU"
    ip -n arsacc-lan addr add 11.1.0.254/24 dev br0
    ip -n arsacc-lan link set br0 up
    veth inet lan 11.0.10.1/30 lan wan 11.0.10.2/30
    ip -n arsacc-lan route add default via 11.0.10.1
    ip -n arsacc-inet route add 11.1.0.0/24 via 11.0.10.2
    for n in 1 2 7; do ip -n "arsacc-h$n" route add default via 11.1.0.254; done
    veth inet relay 12.0.0.1/24 relay eth0 "$RELAY/24"
    ip -n arsacc-relay route add default via 12.0.0.1
    nat 3 masquerade
    nat 4 masquerade
    nat 5 "masquerade fully-random"
    nat 6 "masquerade fully-random"
}

# standin HOST UNIT TAP BLOCK_BASE: the unit's guest on its tap.
standin() {
    local host=$1 unit=$2 tap=$3 base=$4
    veth "$host" "$tap" "172.31.0.$((base + 1))/30" "$unit" eth0 "172.31.0.$((base + 2))/30"
    ip -n "arsacc-$unit" route add default via "172.31.0.$((base + 1))"
}
# member UNIT SUBNET ADDRESS MTU: a network's address and route, as a
# member's guest carries them (network.guest): MTU is its host's uplink's
# less 86.
member() {
    local gw
    gw=$(ip -n "arsacc-$1" -4 route show default | awk '{print $3}')
    ip -n "arsacc-$1" addr add "$3/32" dev eth0
    ip -n "arsacc-$1" route add "$2" via "$gw" src "$3" mtu "$4"
}
# link_mtu HOST TAP UNIT MTU: UNIT's eth0 and its tap on HOST at MTU, its
# default and link routes kept at 1500, as a member's guest and tap are
# when its network's MTU exceeds a tap's (network.guest).
link_mtu() {
    local host=$1 tap=$2 unit=$3 mtu=$4 gw link
    gw=$(ip -n "arsacc-$unit" -4 route show default | awk '{print $3}')
    link=$(ip -n "arsacc-$unit" -4 route show dev eth0 proto kernel scope link | awk '{print $1, $NF; exit}')
    # shellcheck disable=SC2086
    set -- $link
    ip -n "arsacc-$unit" route replace default via "$gw" dev eth0 mtu 1500
    ip -n "arsacc-$unit" route replace "$1" dev eth0 proto kernel scope link src "$2" mtu 1500
    ip -n "arsacc-$unit" link set eth0 mtu "$mtu"
    ip -n "arsacc-$host" link set "$tap" mtu "$mtu"
}
setup_standins() {
    standin h2 u2 arsvc0 0
    standin h2 v2 arsvc1 4
    local n jumbo=$((LAN_MTU - 86))
    for n in 3 4 5 6 7; do standin "h$n" "u$n" arsvc0 0; done
    member u2 10.77.0.0/24 10.77.0.18 "$jumbo"
    member u2 10.84.0.0/24 10.84.0.18 "$jumbo"
    member v2 10.77.0.0/24 10.77.0.19 "$jumbo"
    member u7 10.84.0.0/24 10.84.0.114 "$jumbo"
    member u3 10.81.0.0/24 10.81.0.50 1414
    member u4 10.81.0.0/24 10.81.0.66 1414
    member u5 10.82.0.0/24 10.82.0.82 1414
    member u5 10.83.0.0/24 10.83.0.82 1414
    member u6 10.82.0.0/24 10.82.0.98 1414
    member u6 10.83.0.0/24 10.83.0.98 1414
    link_mtu h2 arsvc0 u2 "$jumbo"
    link_mtu h2 arsvc1 v2 "$jumbo"
    link_mtu h7 arsvc0 u7 "$jumbo"
    local u specs
    for u in u2 v2 u3 u4 u5 u6 u7; do
        case $u in
        u2) specs="tcp:4500 udp:4500 tcp:4501 tcp:5201 sink:5202" ;;
        v2) specs="tcp:4500 udp:4500" ;;
        *) specs="tcp:4500 udp:4500 sink:5202" ;;
        esac
        # shellcheck disable=SC2086
        ip netns exec "arsacc-$u" python3 -I "$probe" serve "$u" $specs >"$work/$u.log" 2>&1 &
        echo $! >"$work/$u.pid"
    done
    for u in u4 u6; do
        ip netns exec "arsacc-$u" python3 -I "$here/networks-acceptance.py" sink 5300 "$work/$u.sink" \
            >"$work/$u.sink.log" 2>&1 &
        echo $! >"$work/$u.sink.pid"
    done
    ip netns exec arsacc-inet python3 -I "$probe" serve inet tcp:7777 udp:7777 sink:7778 >"$work/inet.log" 2>&1 &
    echo $! >"$work/inet.pid"
}

bao() { ns bao env HOME="$ACC_ROOT/bao" BAO_ADDR=http://127.0.0.1:8200 BAO_TOKEN="$BAO_TOKEN" "$ACC_ROOT/bin/bao" "$@"; }
# make_ca MOUNT CN PREFIX: a root CA on MOUNT and a certificate for the relay
# from it: PREFIX-ca.pem, PREFIX.crt and PREFIX.key.
make_ca() {
    bao secrets enable -path="$1" pki >/dev/null
    bao secrets tune -max-lease-ttl=720h "$1" >/dev/null
    bao write -field=certificate "$1/root/generate/internal" common_name="$2" ttl=720h \
        key_type=ec key_bits=256 >"$pki/$3-ca.pem"
    bao write "$1/roles/relay" allowed_domains=relay.arsacc.test allow_bare_domains=true allow_ip_sans=true \
        key_type=ec key_bits=256 max_ttl=72h >/dev/null
    bao write -format=json "$1/issue/relay" common_name=relay.arsacc.test ip_sans="$RELAY" ttl=48h |
        python3 -I -c '
import json, sys
d = json.load(sys.stdin)["data"]
open(sys.argv[1], "w").write(d["certificate"] + "\n")
open(sys.argv[2], "w").write(d["private_key"] + "\n")' "$pki/$3.crt" "$pki/$3.key"
    chmod 0600 "$pki/$3.key"
}
setup_pki() {
    mkdir -p "$ACC_ROOT/bao" "$pki"
    chmod 0700 "$ACC_ROOT/bao"
    ip netns exec arsacc-bao env HOME="$ACC_ROOT/bao" "$ACC_ROOT/bin/bao" server -dev \
        -dev-root-token-id="$BAO_TOKEN" -dev-listen-address=127.0.0.1:8200 >"$work/bao.log" 2>&1 &
    echo $! >"$work/bao.pid"
    wait_until 30 bao status || { cat "$work/bao.log" >&2; exit 1; }
    make_ca pki "arsacc relay CA" relay
    make_ca pki-rogue "arsacc rogue CA" rogue
}

# relay_start PREFIX: the relay with PREFIX.crt and PREFIX.key.
relay_start() {
    mkdir -p "$ACC_ROOT/relay"
    cat >"$ACC_ROOT/relay/relay.toml" <<EOF
http_bind_addr = "$RELAY:80"
relay_urls = ["$RELAY_URL/"]
enable_quic_addr_discovery = true
enable_metrics = false

[tls]
https_bind_addr = "$RELAY:443"
quic_bind_addr = "$RELAY:7842"
cert_mode = "Manual"
manual_cert_path = "$pki/$1.crt"
manual_key_path = "$pki/$1.key"
EOF
    echo "== relay with $1.crt, $(date)" >>"$work/relay.log"
    ip netns exec arsacc-relay env RUST_LOG=info "$ACC_ROOT/bin/iroh-relay" \
        --config-path "$ACC_ROOT/relay/relay.toml" >>"$work/relay.log" 2>&1 &
    echo $! >"$work/relay.pid"
    wait_until 20 sh -c "ip netns exec arsacc-relay ss -Hltn 'sport = 443' | grep -q ." ||
        { tail -20 "$work/relay.log" >&2; return 1; }
}
relay_stop() {
    local pid
    pid=$(cat "$work/relay.pid" 2>/dev/null) || return 0
    kill "$pid" 2>/dev/null || true
    for _ in $(seq 100); do kill -0 "$pid" 2>/dev/null || break; sleep 0.1; done
    rm -f "$work/relay.pid"
}

id_of() { cat "$ACC_ROOT/h$1/id"; }
make_keys() {
    local n
    for n in 1 2 3 4 5 6 7 2x; do
        mkdir -p "$ACC_ROOT/h$n/state"
        printf 'state_dir = "%s"\n[stacks]\nkernel = "example.org/kernel@%s"\n[mesh]\nname = "arson-0"\nkey_file = "%s"\n' \
            "$ACC_ROOT/h$n/state" "$FAKE_DIGEST" "$ACC_ROOT/h$n/mesh.key" >"$ACC_ROOT/h$n/init.toml"
        "$bin" --config "$ACC_ROOT/h$n/init.toml" mesh init >"$ACC_ROOT/h$n/id"
        rm "$ACC_ROOT/h$n/init.toml"
    done
}

# networks_config NETWORK...: the [networks.*] tables of those networks.
networks_config() {
    local n
    for n in "$@"; do
        case $n in
        fdb) printf '\n[networks.fdb]\nsubnet = "10.77.0.0/24"\ntransport = "direct"\nhosts = { arson-1 = "10.77.0.0/28", arson-2 = "10.77.0.16/28" }\n' ;;
        eim) printf '\n[networks.eim]\nsubnet = "10.81.0.0/24"\ntransport = "direct"\nhosts = { arson-1 = "10.81.0.0/28", arson-3 = "10.81.0.48/28", arson-4 = "10.81.0.64/28" }\n' ;;
        sym) printf '\n[networks.sym]\nsubnet = "10.82.0.0/24"\ntransport = "direct"\nhosts = { arson-5 = "10.82.0.80/28", arson-6 = "10.82.0.96/28" }\n' ;;
        symany) printf '\n[networks.symany]\nsubnet = "10.83.0.0/24"\ntransport = "any"\nhosts = { arson-5 = "10.83.0.80/28", arson-6 = "10.83.0.96/28" }\n' ;;
        lan) printf '\n[networks.lan]\nsubnet = "10.84.0.0/24"\ntransport = "any"\nhosts = { arson-1 = "10.84.0.0/28", arson-2 = "10.84.0.16/28", arson-7 = "10.84.0.112/28" }\n' ;;
        esac
    done
}
# host_config N KEY_DIR PEERS ADDRESSES NETWORKS: host N's configuration.
host_config() {
    local n=$1 keys=$2 peers=$3 addresses=$4 networks=$5 p
    cat <<EOF
# Written by scripts/networks-acceptance.sh.
state_dir = "$ACC_ROOT/h$keys/state"

[network]
subnet = "172.30.0.0/16"
dns = ["12.0.0.53"]
uplink = "eth0"

[mesh]
name = "arson-$n"
key_file = "$ACC_ROOT/h$keys/mesh.key"
relays = ["$RELAY_URL"]
relay_ca = "$pki/relay-ca.pem"

[mesh.hosts]
$(for p in $peers; do echo "arson-$p = \"$(id_of "$p")\""; done)

[mesh.addresses]
$addresses
EOF
    if [ "$n" = 1 ]; then
        cat <<EOF

[firecracker]
firecracker = "$ACC_ROOT/bin/firecracker"
jailer = "$ACC_ROOT/bin/jailer"

[kernel]
image = "$KERNEL"

[images]
auth_file = "$ACC_ROOT/auth.json"

[stacks]
kernel = "$KERNEL"
subnet = "172.31.0.0/24"

[stacks.grants.acc]
paths = ["$stackdir"]
networks = ["fdb"]
vcpus = 2
memory = "1G"

[stacks.grants.wg]
paths = ["$stackdir"]
networks = ["lan", "eim"]
egress = true
publish = ["8080/tcp"]
vcpus = 5
memory = "1280M"
EOF
    else
        printf '\n[stacks]\nkernel = "example.org/kernel@%s"\nsubnet = "172.31.0.0/24"\n' "$FAKE_DIGEST"
    fi
    # shellcheck disable=SC2086
    networks_config $networks
}
write_configs() {
    host_config 1 1 "2 3 4 7" 'arson-2 = ["11.1.0.2:7843"]
arson-7 = ["11.1.0.7:7843"]' "fdb eim lan" >"$(conf 1)"
    host_config 2 2 "1 7" 'arson-1 = ["11.1.0.1:7843"]
arson-7 = ["11.1.0.7:7843"]' "fdb lan" >"$(conf 2)"
    host_config 3 3 "1 4" "" eim >"$(conf 3)"
    host_config 4 4 "1 3" "" eim >"$(conf 4)"
    host_config 5 5 "6" "" "sym symany" >"$(conf 5)"
    host_config 6 6 "5" "" "sym symany" >"$(conf 6)"
    host_config 7 7 "1 2" 'arson-1 = ["11.1.0.1:7843"]
arson-2 = ["11.1.0.2:7843"]' lan >"$(conf 7)"
    # Another key at arson-2's address, for mesh check's TLS failure.
    host_config 2 2x "1 7" 'arson-1 = ["11.1.0.1:7843"]' "fdb lan" >"$ACC_ROOT/h2x/config.toml"
}

# register N STACK UNITS MEMBERS: registers stack STACK on host N under
# the stacks lock, each file replaced whole, as `stack up` would, then
# reloads the stack firewall. UNITS is the stack's services as JSON,
# MEMBERS addresses.json's members.
register() {
    local n=$1 stack=$2 units=$3 members=$4 dir
    dir=$(state "$n")/stacks
    mkdir -p "$dir/$stack"
    echo "{ \"name\": \"$stack\", \"services\": $units }" >"$dir/$stack/stack.json.new"
    python3 -I -c '
import json, sys
units = json.loads(sys.argv[1])
print(json.dumps({"stacks": {sys.argv[2]: {u: i for i, u in enumerate(units)}}, "members": json.loads(sys.argv[3])}))
' "$units" "$stack" "$members" >"$dir/addresses.json.new"
    flock "$dir/stacks.lock" sh -c "mv '$dir/$stack/stack.json.new' '$dir/$stack/stack.json' &&
        mv '$dir/addresses.json.new' '$dir/addresses.json'"
    ars "$n" stack network up >/dev/null
}
held() { echo "{ \"address\": \"$1\", \"stack\": \"$2\", \"unit\": \"$3\" }"; }
service() { echo "{ \"image\": \"example.org/$1@$FAKE_DIGEST\", \"networks\": { $2 } }"; }
lan_member='"lan": { "serve": ["4500/tcp", "4500/udp", "5202/tcp"], "links": { "bulk.arson-1": ["4500/tcp", "4500/udp", "5202/tcp"] } }'
register_h2() {
    register 2 s2 "{ \"u2\": $(service u2 "\"fdb\": { \"serve\": [\"4500/tcp\", \"4500/udp\", \"5201/tcp\"], \"links\": { \"client.arson-1\": [\"7000/tcp\", \"7001/tcp\"] } }, $lan_member"),
        \"v2\": $(service v2 '"fdb": { "serve": ["4500/tcp"] }') }" \
        "{ \"fdb\": { \"u2\": $(held 10.77.0.18 s2 u2), \"v2\": $(held 10.77.0.19 s2 v2) },
          \"lan\": { \"u2\": $(held 10.84.0.18 s2 u2) } }"
}
register_nat_hosts() {
    register 7 s7 "{ \"u7\": $(service u7 '"lan": { "serve": ["4500/tcp", "4500/udp", "5202/tcp"], "links": { "bulk.arson-1": ["4500/tcp", "4500/udp"], "u2.arson-2": ["5202/tcp"] } }') }" \
        "{ \"lan\": { \"u7\": $(held 10.84.0.114 s7 u7) } }"
    local ports='["4500/tcp", "4500/udp", "5300/udp", "5202/tcp"]'
    register 3 s3 "{ \"u3\": $(service u3 "\"eim\": { \"serve\": $ports, \"links\": { \"u4.arson-4\": $ports, \"bulk.arson-1\": [\"4500/tcp\", \"5202/tcp\"] } }") }" \
        "{ \"eim\": { \"u3\": $(held 10.81.0.50 s3 u3) } }"
    register 4 s4 "{ \"u4\": $(service u4 "\"eim\": { \"serve\": $ports, \"links\": { \"u3.arson-3\": $ports } }") }" \
        "{ \"eim\": { \"u4\": $(held 10.81.0.66 s4 u4) } }"
    local sym='["4500/tcp", "4500/udp", "5300/udp"]' n p
    for n in 5 6; do
        p=$((11 - n))
        register "$n" "s$n" "{ \"u$n\": $(service "u$n" "\"sym\": { \"serve\": $sym, \"links\": { \"u$p.arson-$p\": $sym } },
            \"symany\": { \"serve\": $sym, \"links\": { \"u$p.arson-$p\": $sym } }") }" \
            "{ \"sym\": { \"u$n\": $(held "10.82.0.$((n * 16 + 2))" "s$n" "u$n") },
              \"symany\": { \"u$n\": $(held "10.83.0.$((n * 16 + 2))" "s$n" "u$n") } }"
    done
}

setup_process_hosts() {
    local n
    for n in 2 3 4 5 6 7; do
        ars "$n" network up >/dev/null
        ars "$n" stack network up >/dev/null
    done
    register_nat_hosts
    for n in 2 3 4 5 6 7; do start_mesh "$n"; done
}

# The real host's units, as the code writes them, and what confines them.
write_units() {
    mkdir -p "$shim" "$work/units"
    cat >"$shim/systemctl" <<EOF
#!/bin/sh
# Written by scripts/networks-acceptance.sh: arsonist's stack units are
# enabled for this boot only, in /run/systemd/system.
case "\$1" in
enable | disable) verb=\$1; shift; exec $(command -v systemctl) "\$verb" --runtime "\$@" ;;
esac
exec $(command -v systemctl) "\$@"
EOF
    chmod 0755 "$shim/systemctl"
    "$bin" --config "$(conf 1)" install --print >"$work/units/install-print.txt"
    helper units "$work/units" arsonist-mesh.service arsonist-stack-network.service <"$work/units/install-print.txt"
    install -m 0644 "$work/units/arsonist-mesh.service" "$work/units/arsonist-stack-network.service" "$unitdir/"
    local u
    for u in "${systemd_units[@]}"; do
        mkdir -p "$unitdir/$u.d"
        cat >"$unitdir/$u.d/$dropin" <<EOF
# Written by scripts/networks-acceptance.sh, which removes it: arson-1's
# units run in its network namespace, and nowhere else.
[Service]
NetworkNamespacePath=/run/netns/arsacc-h1
ExecStartPre=/bin/sh -c 'test "\$\$(stat -L -c %%i /proc/self/ns/net)" = "\$\$(stat -L -c %%i /run/netns/arsacc-h1)"'
EOF
    done
    systemctl daemon-reload
}

pull_images() {
    log "pulling images from the host's namespace"
    ars_pull images update
}

phase_setup() {
    [ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 1; }
    [ -c /dev/kvm ] || { echo "no /dev/kvm" >&2; exit 1; }
    local tool
    for tool in nft ip nsenter unshare flock python3 mkfs.erofs mkfs.ext4 systemctl journalctl curl \
        sha256sum file ethtool ss tar tcpdump timeout; do
        command -v "$tool" >/dev/null || { echo "missing $tool" >&2; exit 1; }
    done
    if [ -e "$ACC_ROOT" ] || ip netns list | grep -q '^arsacc-' ||
        ls "$unitdir"/arsonist-* >/dev/null 2>&1; then
        echo "$ACC_ROOT, arsacc-* namespaces or arsonist units in $unitdir exist already; run cleanup first" >&2
        exit 1
    fi
    local before
    before=$(host_py snapshot)
    mkdir -p "$ACC_ROOT" "$work" "$stackdir"
    chmod 0755 "$ACC_ROOT"
    echo "$before" >"$ACC_ROOT/snapshot.before"
    install_binaries
    make_keys
    setup_namespaces
    setup_pki
    relay_start relay
    write_configs
    setup_standins
    setup_process_hosts
    h1 "$bin" --config "$(conf 1)" network up
    write_units
    pull_images
}

test_versions() {
    log "versions"
    {
        echo "arsonist: $("$bin" --version) ($(sha256sum "$bin" | cut -c1-16))"
        echo "arsonist-init: $("$ACC_ROOT/bin/arsonist-init" --version 2>&1 | head -1) ($(sha256sum "$ACC_ROOT/bin/arsonist-init" | cut -c1-16))"
        echo "firecracker: $("$ACC_ROOT/bin/firecracker" --version | head -1)"
        echo "iroh-relay: $("$ACC_ROOT/bin/iroh-relay" --version), necessary-nu/iroh $(cat "$ACC_ROOT/bin/iroh-relay.rev" 2>/dev/null || echo '?')"
        echo "openbao: $("$ACC_ROOT/bin/bao" version | head -1); $(cat "$ACC_ROOT/download/openbao.verified")"
        echo "kernel image: $KERNEL"
        echo "host kernel: $(uname -r)"
        echo "systemd: $(systemctl --version | head -1)"
        echo "nft: $(nft --version)"
    } | tee "$work/versions.txt"
}

caps() { awk '/^Cap(Prm|Eff|Bnd|Amb):/ {printf "%s%s ", $1, $2}' "/proc/$1/status"; }
same_netns() { [ "$(stat -L -c %i "/proc/$1/ns/net")" = "$(stat -L -c %i /run/netns/arsacc-h1)" ]; }
active() { [ "$(systemctl show -P ActiveState "$1")" = active ]; }
mesh_pid() { systemctl show -P MainPID arsonist-mesh.service; }
restarts() { systemctl show -P NRestarts arsonist-mesh.service; }
# restarted N: systemd has restarted the mesh since it counted N restarts.
restarted() { [ "$(restarts)" -gt "$1" ] && active arsonist-mesh.service && [ "$(mesh_pid)" != 0 ]; }
routes1() { ns h1 ip -4 route show dev arsmesh0 | awk '{print $1}' | sort | tr '\n' ' '; }

# [spec:ars:req:network.throughput/test]
test_unit() {
    log "arsonist-mesh.service on arson-1, under systemd with its own hardening"
    now >"$work/unit.since"
    systemctl start arsonist-mesh.service
    soon "arsonist-mesh.service is active" 30 active arsonist-mesh.service
    check "and arsonist-stack-network.service, which it requires" active arsonist-stack-network.service
    local pid cg
    pid=$(mesh_pid)
    echo "$pid" >"$work/mesh1.pid"
    detail="net ns $(readlink "/proc/$pid/ns/net")"
    check "the mesh runs in arsacc-h1's network namespace" same_netns "$pid"
    expect "its capability sets hold CAP_NET_ADMIN alone" \
        "^CapPrm:0000000000001000 CapEff:0000000000001000 CapBnd:0000000000001000 CapAmb:0000000000000000 $" caps "$pid"
    expect "no new privileges, and a seccomp filter" "^NoNewPrivs:1 Seccomp:2 " \
        sh -c "awk '/^(NoNewPrivs|Seccomp):/ {printf \"%s%s \", \$1, \$2}' /proc/$pid/status"
    systemctl show -p CapabilityBoundingSet -p DevicePolicy -p DeviceAllow -p ProtectSystem \
        -p ReadWritePaths -p SystemCallFilter -p RestrictNamespaces -p NetworkNamespacePath \
        arsonist-mesh.service | cut -c1-300 >"$work/mesh-unit-properties.txt"
    sed 's/^/INFO  arsonist-mesh.service| /' "$work/mesh-unit-properties.txt" | tee -a "$results"
    expect "systemd holds it to CAP_NET_ADMIN" "^CapabilityBoundingSet=cap_net_admin$" \
        grep CapabilityBoundingSet "$work/mesh-unit-properties.txt"
    expect "DevicePolicy=closed, /dev/net/tun the one device it may open for writing (ProtectClock= adds the RTC, read-only)" \
        "^DevicePolicy=closed DeviceAllow=char-rtc r DeviceAllow=/dev/net/tun rw$" \
        sh -c "grep -E '^Device' '$work/mesh-unit-properties.txt' | tr '\n' ' ' | sed 's/ \$//'"
    expect "ProtectSystem=strict" "^ProtectSystem=strict$" grep ProtectSystem "$work/mesh-unit-properties.txt"
    expect "SystemCallFilter=@system-service: ioctl and sendmsg allowed, mount, reboot and init_module not" \
        "^ioctl sendmsg $" sh -c "systemctl show -P SystemCallFilter arsonist-mesh.service | tr ' ' '\n' |
            grep -xE 'ioctl|sendmsg|mount|reboot|init_module' | sort | tr '\n' ' '"
    expect "in its mount namespace / and /usr are read-only, its state directory writable" \
        "^/ ro .*;/usr ro .*;$(state 1) rw " \
        sh -c "python3 -I '$here/networks-acceptance.py' mounts $pid / /usr $(state 1) | tr '\n' ';'"
    cg=/sys/fs/cgroup$(systemctl show -P ControlGroup arsonist-mesh.service)
    expect "in its cgroup /dev/net/tun and /dev/null open, /dev/kvm does not" \
        "^/dev/net/tun ok;/dev/null ok;/dev/kvm EPERM;$" \
        sh -c "python3 -I '$here/networks-acceptance.py' devices '$cg' /dev/net/tun /dev/null /dev/kvm | tr '\n' ';'"
    finding "systemd-analyze security arsonist-mesh.service: $(systemd-analyze security arsonist-mesh.service 2>&1 | tail -1)"

    soon "the mesh made arsmesh0 in arsacc-h1" 20 ns h1 ip link show arsmesh0
    expect "arsmesh0's MTU is arson-1's uplink's ($LAN_MTU) less 86" "mtu $((LAN_MTU - 86)) " \
        ns h1 ip link show arsmesh0
    expect "with checksum, TCP and UDP segmentation offload" \
        "tx-checksumming: on .*tcp-segmentation-offload: on .*tx-udp-segmentation: on" \
        sh -c "ip netns exec arsacc-h1 ethtool -k arsmesh0 | grep -E '^(tcp-segmentation-offload|tx-udp-segmentation|tx-checksumming):' | tr -s '\n ' ' '"
    expect "and IPv6 off on it, written in /proc/sys" "^1$" ns h1 cat /proc/sys/net/ipv6/conf/arsmesh0/disable_ipv6
    expect "it routed the other hosts' blocks into arsmesh0 with ip" "^10.77.0.16/28 10.81.0.48/28 10.81.0.64/28 10.84.0.112/28 10.84.0.16/28 $" routes1
    soon "it connected to arson-2 over the LAN, directly" 30 path_is 1 arson-2 direct
    expect "at the address it lists" '^"11.1.0.2:7843"$' field 1 arson-2 remote
    expect "its status file is root's alone" "^-rw------- 1 0 0 " ls -ln "$(status_file 1)"
    expect "its control socket is root's alone" "^srw------- 1 0 0 " ls -ln "$(state 1)/mesh/control.sock"
    sleep 2
    detail=$(mesh_log 1 | g -i 'denied\|not permitted\|EPERM\|EACCES\|read-only file system' | head -5)
    check "nothing in its journal was refused by the sandbox" test -z "$detail"

    log "arsonist-mesh.service restarts on failure"
    local t0 n
    t0=$SECONDS
    n=$(restarts)
    systemctl kill --kill-whom=main --signal=SIGKILL arsonist-mesh.service
    soon "after SIGKILL, systemd starts it again (Restart=on-failure, RestartSec=5)" 30 restarted "$n"
    finding "the mesh ran again $((SECONDS - t0)) s after the SIGKILL, as run $(($(restarts) + 1)), pid $(mesh_pid) (was $pid)"
    soon "with arsmesh0 back" 20 ns h1 ip link show arsmesh0
    expect "and its routes" "^10.77.0.16/28 10.81.0.48/28 10.81.0.64/28 10.84.0.112/28 10.84.0.16/28 $" routes1
    soon "the new run connected to arson-2 again" 30 sh -c \
        "journalctl --no-pager -q -o cat _PID=$(mesh_pid) | grep -qE '(connected to|accepted) arson-2 over direct'"
    mesh_pid >"$work/mesh1.pid"
}

client_address() {
    python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["members"]["fdb"]["client"]["address"])' \
        "$(state 1)/stacks/addresses.json"
}
inst() { echo "arsonist-stack@acc:$1.service"; }
jlog() { journalctl --no-pager -q -o cat -u "$(inst "$1")" --since "@$2"; }
wait_log() {
    local deadline=$((SECONDS + $4))
    while ((SECONDS < deadline)); do
        jlog "$1" "$2" | grep -- "$3" >/dev/null && return 0
        sleep 1
    done
    return 1
}
probe_results() {
    local n=0 label verdict rest
    while read -r _ _ _ label verdict rest; do
        n=$((n + 1))
        if [ "$verdict" = PASS ]; then pass "$2: $label ($rest)"; else fail "$2: $label" "$rest"; fi
    done < <(grep ' PROBE ' <<<"$1" || true)
    [ "$n" -gt 0 ] || fail "$2: probes" "no probe ran"
}

write_stack() {
    mkdir -p "$stackdir/guest"
    install -m 0644 "$here/stack-acceptance-unit.py" "$stackdir/guest/unit.py"
    install -m 0644 "$here/netns-probe.py" "$stackdir/guest/netns-probe.py"
    install -m 0644 "$probe" "$stackdir/guest/mesh-netns-probe.py"
    cat >"$stackdir/acc.toml" <<EOF
name = "acc"

[services.client]
image = "$PY"
memory = "256M"
command = ["python3", "/acc/unit.py", "run", "client", "/acc/plan.client"]
files = [{ host = "guest", guest = "/acc" }]
networks.fdb = { serve = ["7000/tcp", "7000/udp"], links = { "u2.arson-2" = ["4500/tcp", "4500/udp", "4501/tcp"] } }
EOF
    cat >"$stackdir/guest/plan.client" <<EOF
serve tcp:7000 udp:7000 tcp:7001
identity
addresses
path u2.arson-2
path 12.0.0.1
run cat /sys/class/net/eth0/mtu
await u2.arson-2 4500 120
probe client-to-u2.arson-2:4500/tcp-linked-served u2@src saw tcp u2.arson-2 4500
probe client-to-u2.arson-2:4500/udp-linked-served u2@src saw udp u2.arson-2 4500
probe client-to-u2.arson-2:4501/tcp-linked-not-served-dropped-at-arson-2 BLOCKED saw tcp u2.arson-2 4501
probe client-to-u2.arson-2:5201/tcp-served-not-linked-dropped-at-arson-1 BLOCKED saw tcp u2.arson-2 5201
probe client-to-v2:4500/tcp-not-linked BLOCKED saw tcp 10.77.0.19 4500
probe client-resolves-no-v2.arson-2 UNRESOLVED resolve v2.arson-2
probe client-to-an-unregistered-address-in-arson-2's-block BLOCKED saw tcp 10.77.0.29 4500
run python3 /acc/mesh-netns-probe.py send tcp u2.arson-2 4500 --size 4000 --tag full-size --timeout 5
say probes-done
wait
EOF
}

# [spec:ars:req:network.directory/test]
# [spec:ars:req:network.access/test]
# [spec:ars:req:network.guest+1/test]
# [spec:ars:req:network.carriage+1/test]
test_vms() {
    log "a real VM on arson-1, the link gate, the directory both ways, over the mesh"
    write_stack
    ars_pull stack pull -f "$stackdir/acc.toml"
    local since client out
    since=$(now)
    echo "$since" >"$work/vms.since"
    h1_stack up -f "$stackdir/acc.toml" 2>&1 | tee "$work/up.log" || fail "stack up acc" "failed; see $work/up.log"
    detail=$(find "$unitdir" /etc/systemd/system -maxdepth 1 -name 'arsonist-stack@*' 2>/dev/null)
    check "stack up wrote its unit files to $unitdir alone" \
        sh -c "test -e '$unitdir/arsonist-stack@.service' && ! ls /etc/systemd/system/arsonist-stack* >/dev/null 2>&1"
    check "and enabled them for this boot only" test -L "$unitdir/multi-user.target.wants/$(inst client)"
    client=$(client_address)
    echo "$client" >"$work/client.address"
    wait_log client "$since" 'waiting to boot until' 60 || true
    h1_stack ps acc | tee "$work/ps-gated.txt"
    expect "stack ps: client waits for u2.arson-2, which arson-2 has not registered" \
        "waits for u2.arson-2 on network fdb" cat "$work/ps-gated.txt"
    expect "the supervisor says so in the journal" "waiting to boot until u2.arson-2 on network fdb to resolve" \
        jlog client "$since"
    soon "arson-2's mesh has client.arson-1 as arson-1 announced it, before it booted" 30 \
        entry_is 2 arson-1 fdb client.arson-1 "$client 7000/tcp 7000/udp"
    register_h2
    soon "once arson-2 registers u2 and v2, arson-1's mesh has u2.arson-2 as arson-2 announced it" 30 \
        entry_is 1 arson-2 fdb u2.arson-2 "10.77.0.18 4500/tcp 4500/udp 5201/tcp"
    soon "and hands it to the stack firewall with nft: a link rule to 10.77.0.18" 20 linked 1 10.77.0.18
    expect "arson-1 has no link rule to v2, which client does not link" "^0$" \
        sh -c "nsenter --net=/run/netns/arsacc-h1 nft list chain ip arsonist_stacks network_links | grep -c 'ip daddr 10.77.0.19 ' || true"
    if wait_log client "$since" 'acc:client: booting' 60; then
        pass "the links gate released client and it booted"
    else
        fail "the links gate released client" "no boot; $(jlog client "$since" | tail -3 | tr '\n' ';')"
    fi
    if wait_log client "$since" 'ACC client probes-done' 300; then
        out=$(jlog client "$since")
        echo "$out" >"$work/client.log"
        expect "client's /etc/hosts names u2.arson-2, on arson-2" "HOSTS 10.77.0.18 u2.arson-2$" echo "$out"
        expect "and itself, client.arson-1" "HOSTS $client client.arson-1$" echo "$out"
        expect "it sends to u2.arson-2 from $client, with the route MTU of arson-1's uplink" \
            "PATH u2.arson-2 src=$client mtu=$((LAN_MTU - 86))$" echo "$out"
        expect "which its eth0 carries too, more than a tap's 1500" \
            "RUN cat /sys/class/net/eth0/mtu => 0 $((LAN_MTU - 86))$" echo "$out"
        expect "while it sends anywhere else from its stack address at 1500, as without networks" \
            "PATH 12.0.0.1 src=172\.31\.0\.[0-9]+ mtu=1500$" echo "$out"
        probe_results "$out" "acc:client"
    else
        fail "client's probes" "no probes-done; $(jlog client "$since" | tail -3 | tr '\n' ';')"
    fi
    expect "a 4000-byte TCP message from client to u2.arson-2, both on hosts with 9000-byte uplinks" \
        "RUN python3 /acc/mesh-netns-probe.py send tcp u2.arson-2 4500 .* => 0 u2 saw $client$" \
        grep 'mesh-netns-probe.py send' "$work/client.log"
    expect "from arson-2, u2 reaches client on 7000/tcp, which it links and client serves" \
        "^client saw 10.77.0.18$" send u2 tcp "$client" 7000
    expect "and a 4000-byte TCP message" "^client saw 10.77.0.18$" send u2 tcp "$client" 7000 --size 4000 --timeout 5
    expect "and on 7000/udp, which client serves but u2 does not link: dropped at arson-2" "^silent$" \
        send u2 udp "$client" 7000 --timeout 1.5
    expect "u2 on 7001/tcp, which it links but client does not serve: dropped at arson-1" "^silent$" \
        send u2 tcp "$client" 7001 --timeout 1.5
    expect "v2, which links nothing, on 7000/tcp: dropped at arson-2" "^silent$" \
        send v2 tcp "$client" 7000 --timeout 1.5
    expect "arson-1's mesh status: arson-2 connected directly, at the address it lists" \
        "^arson-2 [0-9a-f]{10}: connected, direct 11\.1\.0\.2:7843, rtt" status_of 1 arson-2
    status_of 1 arson-2 | sed 's/^/INFO  h1 mesh status| /' | tee -a "$results"
}

# [spec:ars:req:mesh.check/test]
# [spec:ars:req:mesh.status/test]
test_nat_eim() {
    log "NAT with endpoint-independent mapping: arson-3 and arson-4, introduced by the relay"
    local p
    for p in "3 arson-4" "4 arson-3" "3 arson-1" "1 arson-3" "1 arson-4"; do
        # shellcheck disable=SC2086
        set -- $p
        soon "h$1 connected to $2, and the path is direct" 90 path_is "$1" "$2" direct
    done
    expect "arson-3 reaches arson-4 at arsacc-nat4's address, the port it mapped 7843 to" \
        '^"13\.0\.4\.2:[0-9]+"$' field 3 arson-4 remote
    expect "arson-1 reaches arson-3 at arsacc-nat3's" '^"13\.0\.3\.2:[0-9]+"$' field 1 arson-3 remote
    expect "arson-3's mesh first had arson-4 over the relay" "(connected to|accepted) arson-4 over relay $RELAY_URL/" \
        mesh_log 3
    expect "then on a direct path to the NAT" "the path to arson-4 is direct 13\.0\.4\.2:" mesh_log 3
    expect "arson-1, under systemd, did too" "the path to arson-3 is direct 13\.0\.3\.2:" mesh_log 1
    checked 3 eim
    expect "mesh check on arson-3: a direct path to arson-4" \
        "^  arson-4  direct 13\.0\.4\.2:[0-9]+, rtt [0-9.]+ ms$" pair_line 3 eim arson-4
    expect "and to arson-1" "^  arson-1  direct 11\.1\.0\.1:7843, rtt [0-9.]+ ms$" pair_line 3 eim arson-1
    expect "the check passes" "^exit 0$" check_exit 3 eim
    checked 1 eim
    expect "mesh check on arson-1: direct to arson-3" "^  arson-3  direct 13\.0\.3\.2:[0-9]+, rtt" pair_line 1 eim arson-3
    expect "and to arson-4" "^  arson-4  direct 13\.0\.4\.2:[0-9]+, rtt" pair_line 1 eim arson-4
    expect "the check passes" "^exit 0$" check_exit 1 eim
    expect "u3 -> u4 over UDP" "^u4 saw 10.81.0.50$" send u3 udp 10.81.0.66 4500
    expect "u4 -> u3 over TCP" "^u3 saw 10.81.0.66$" send u4 tcp 10.81.0.50 4500
    status_of 3 arson-4 | sed 's/^/INFO  h3 mesh status| /' | tee -a "$results"
}

# [spec:ars:req:network.transport/test]
# [spec:ars:req:network.failure/test]
# [spec:ars:req:mesh.check/test]
test_nat_sym() {
    log "NAT with endpoint-dependent mapping on both sides: arson-5 and arson-6 have the relay alone"
    soon "h5 connected to arson-6 through the relay" 90 path_is 5 arson-6 relay
    expect "over the relay's URL" "^\"$RELAY_URL/\"$" field 5 arson-6 remote
    sleep 20
    expect "20 s on, the path is still the relay: no hole punch got through" '^"relay"$' field 5 arson-6 path
    expect "so for arson-6" '^"relay"$' field 6 arson-5 path
    checked 5 symany
    expect "mesh check symany (any) on arson-5: only a relay path, which an any network may use" \
        "^  arson-6  only a relay $RELAY_URL/, rtt [0-9.]+ ms$" pair_line 5 symany arson-6
    expect "the check passes" "^exit 0$" check_exit 5 symany
    checked 5 sym
    expect "mesh check sym (direct): relay-only, so its units get host unreachable" \
        "^  arson-6  only a relay $RELAY_URL/, rtt [0-9.]+ ms; sym is direct-only, so its units get host unreachable$" \
        pair_line 5 sym arson-6
    expect "the check fails" "^exit 1$" check_exit 5 sym
    checked 6 sym
    expect "and from arson-6 the same" "^  arson-5  only a relay $RELAY_URL/" pair_line 6 sym arson-5
    expect "u5 -> u6 on symany, through the relay, over UDP" "^u6 saw 10.83.0.82$" send u5 udp 10.83.0.98 4500
    expect "and TCP" "^u6 saw 10.83.0.82$" send u5 tcp 10.83.0.98 4500
    expect "u5 -> u6 on sym, direct-only: host unreachable at once, from arson-6's block" \
        "^unreachable [0-9]{1,2}\.[0-9]+ from 10\.82\.0\.96 code 1$" send u5 udp 10.82.0.98 4500
    expect "a TCP connection too" "^unreachable [0-9]{1,2}\.[0-9]+ from 10\.82\.0\.96 code 1$" send u5 tcp 10.82.0.98 4500
    soon "and counted" 3 counted 5 arson-6 unreachable_relay_on_direct
    status_of 5 arson-6 | tee "$work/status-h5-sym.txt" | sed 's/^/INFO  h5 mesh status| /' | tee -a "$results"
    expect "mesh status says why" "relay path on a direct network \(answered unreachable\)" cat "$work/status-h5-sym.txt"
}

# flood_through N PEER UNIT ADDRESS PATH SINK: floods UNIT's peer at
# ADDRESS 5300/udp, where SINK counts what arrives, for 5 s, with host N's
# uplink narrowed to 100 Mbit/s, so that the path to PEER carries far less
# than the flood, and checks that host N's mesh status counts what its
# full send buffer dropped.
flood_through() {
    local n=$1 peer=$2 unit=$3 address=$4 what=$5 sink=$work/$6.sink before after sunk0 sunk1 out
    soon "h$n's path to $peer is $what" 30 path_is "$n" "$peer" "$what"
    ns "h$n" tc qdisc add dev eth0 root tbf rate 100mbit burst 64kb latency 400ms
    before=$(dropped "$n" "$peer" send_buffer_full)
    sunk0=$(cut -d' ' -f1 "$sink" 2>/dev/null || echo 0)
    out=$(ns "$unit" python3 -I "$here/networks-acceptance.py" flood "$address" 5300 5 1300)
    sleep 3
    after=$(dropped "$n" "$peer" send_buffer_full)
    sunk1=$(cut -d' ' -f1 "$sink" 2>/dev/null || echo 0)
    ns "h$n" tc qdisc del dev eth0 root
    finding "$what path, h$n's uplink at 100 Mbit/s: $unit $out; $((sunk1 - sunk0)) arrived;" \
        "h$n's mesh dropped $((after - before)) from the full send buffer"
    detail="before $before, after $after"
    check "on the $what path, h$n's mesh status counts send-buffer drops" test "$after" -gt "$before"
    status_of "$n" "$peer" | tee "$work/status-sendbuf-h$n.txt" | sed "s/^/INFO  h$n mesh status| /" | tee -a "$results"
    expect "and shows them" "[0-9]+  send buffer full$" cat "$work/status-sendbuf-h$n.txt"
    soon "the $what path carries again once the flood is over" 20 sh -c \
        "ip netns exec arsacc-$unit python3 -I '$probe' send udp $address 4500 | grep -q 'saw'"
}

# [spec:ars:req:mesh.status/test]
test_sendbuf() {
    log "send-buffer drops: a flood larger than the path carries"
    flood_through 5 arson-6 u5 10.83.0.98 relay u6
    flood_through 3 arson-4 u3 10.81.0.66 direct u4
}

# [spec:ars:req:mesh.relays+2/test]
# [spec:ars:req:mesh.check/test]
test_relay_ca() {
    log "relay trust: the relay with a certificate from another CA"
    relay_stop
    relay_start rogue
    expect "the relay now presents a certificate the rogue PKI mount issued" "^ok$" \
        sh -c "ip netns exec arsacc-h5 curl -sS -o /dev/null --cacert '$pki/rogue-ca.pem' https://$RELAY/ && echo ok"
    expect "which does not chain to relay_ca" "(certificate|issuer)" \
        sh -c "ip netns exec arsacc-h5 curl -sS -o /dev/null --cacert '$pki/relay-ca.pem' https://$RELAY/ 2>&1"
    soon "arson-5 lost arson-6, whose only path was the relay" 60 disconnected 5 arson-6
    soon "arson-5's mesh refuses the relay's certificate" 60 sh -c \
        "grep -iE 'UnknownIssuer|invalid peer certificate|certificate' '$work/h5.mesh.log' | grep -q ."
    finding "arson-5's mesh: $(grep -iE 'UnknownIssuer|invalid peer certificate' "$work/h5.mesh.log" | tail -1 | cut -c1-300)"
    checked 5 symany
    expect "mesh check on arson-5: no path, and why: the relay's certificate" \
        "^  arson-6  neither: no relay path \($RELAY_URL/: .*(certificate|UnknownIssuer).*\): are the relays reachable, and do their certificates chain to relay_ca\?$" \
        pair_line 5 symany arson-6
    expect "the check fails" "^exit 1$" check_exit 5 symany
    expect "arson-1, under systemd, refuses it too" "(UnknownIssuer|invalid peer certificate)" mesh_log 1
    expect "and still reaches arson-3 directly" '^"direct"$' field 1 arson-3 path
    relay_stop
    relay_start relay
    soon "with the OpenBao CA's certificate back, arson-5 reaches arson-6 through the relay again" 90 \
        path_is 5 arson-6 relay
    checked 5 symany
    expect "and mesh check finds the relay path" "^  arson-6  only a relay $RELAY_URL/" pair_line 5 symany arson-6
}

# [spec:ars:req:mesh.check/test]
# [spec:ars:req:mesh.membership/test]
test_tls() {
    log "mesh check with another key at arson-2's address"
    stop_mesh 2
    soon "arson-1 heard that arson-2 stopped" 10 disconnected 1 arson-2
    start_mesh 2 "$ACC_ROOT/h2x/config.toml" h2x
    wait_until 20 test -e "$ACC_ROOT/h2x/state/mesh/status.json"
    checked 1 fdb
    expect "mesh check on arson-1: the TLS handshake failed" \
        "^  arson-2  neither: the TLS handshake failed \(.*\): is the key \[mesh.hosts\] lists for it the one at its address\?$" \
        pair_line 1 fdb arson-2
    expect "the check fails" "^exit 1$" check_exit 1 fdb
    check "arson-1 never connected to the impostor" disconnected 1 arson-2
    stop_mesh 2 h2x
    start_mesh 2
    soon "arson-2 back: arson-1 reconnects" 30 path_is 1 arson-2 direct
    checked 1 fdb
    expect "and mesh check finds the direct path again" "^  arson-2  direct 11\.1\.0\.2:7843, rtt" pair_line 1 fdb arson-2
}

link_is() { connected "$1" "$2" && [ "$(field "$1" "$2" link)" = "\"$3\"" ]; }
# routes_to N BLOCK: host N's routes to BLOCK, "DEVICE/METRIC" each.
routes_to() {
    if [ "$1" = 1 ]; then h1 ip -4 route show "$2"; else ns "h$1" ip -4 route show "$2"; fi |
        awk '{ for (i = 1; i < NF; i++) { if ($i == "dev") d = $(i + 1); if ($i == "metric") m = $(i + 1) } printf "%s/%s ", d, m }'
}
dev_bytes() { ns h1 cat "/sys/class/net/$1/statistics/tx_bytes"; }
# lan_cut A B MATCH: drops what the LAN bridges between hosts A and B and
# MATCH matches; lan_mend takes it back.
lan_cut() {
    ns lan nft -f - <<EOF
table bridge arsacc_cut {
  chain forward {
    type filter hook forward priority filter; policy accept;
    iifname { "p$1", "p$2" } oifname { "p$1", "p$2" } $3 drop
  }
}
EOF
}
lan_mend() { ns lan nft delete table bridge arsacc_cut; }
wait_log_unit() {
    local deadline=$((SECONDS + $5))
    while ((SECONDS < deadline)); do
        journalctl --no-pager -q -o cat -u "arsonist-stack@$1:$2.service" --since "@$3" | grep -- "$4" >/dev/null && return 0
        sleep 1
    done
    return 1
}
# restart_with UNIT: restarts stack wg's UNIT to follow the plan on standard
# input, and prints what it said once it has.
restart_with() {
    local unit=$1 since
    { cat; echo "say done"; echo "wait"; } >"$stackdir/guest/plan.$unit"
    since=$(now)
    h1_stack restart wg "$unit" >/dev/null
    wait_log_unit wg "$unit" "$since" "ACC $unit done" 300 || true
    journalctl --no-pager -q -o cat -u "arsonist-stack@wg:$unit.service" --since "@$since" | g "ACC $unit"
}
bulk_serves="run sh /acc/serve.sh bulk sink:5202 sink:5203 tcp:4600 tcp:8080"
# bulk DIRECTIVE...: restarts stack wg's bulk to run DIRECTIVEs once its
# targets accept, and prints what it said.
bulk() {
    {
        echo "serve tcp:4500 udp:4500"
        echo "$bulk_serves"
        echo "await u2.arson-2 5202 120"
        echo "await u7.arson-7 5202 120"
        echo "await u3.arson-3 5202 120"
        printf '%s\n' "$@"
    } | restart_with bulk
}
measure() { echo "run python3 /acc/mesh-netns-probe.py bulk $1 5202 --seconds 10 --streams $2 --tcp-info"; }
# gbit TARGET STREAMS: the goodput of that measurement in bulk's output.
gbit() { sed -n "s/.*mesh-netns-probe.py bulk $1 5202 --seconds [0-9]* --streams $2 --tcp-info => 0 \([0-9.]*\).*/\1/p" | head -1; }
# segment TARGET: the MSS and path MTU bulk's single stream to TARGET had.
segment() { sed -n "s/.*mesh-netns-probe.py bulk $1 5202 --seconds [0-9]* --streams 1 --tcp-info => 0 [0-9.]* \(mss [0-9]* pmtu [0-9]*\).*/\1/p" | head -1; }
# from_standin UNIT ADDRESS STREAMS: bulk TCP from stand-in UNIT to bulk at
# ADDRESS, with the MSS the connection settled on.
from_standin() {
    local out mss
    out=$(ns "$1" python3 -I "$probe" bulk "$2" 5202 --seconds 8 --streams "$3" &
        sleep 4
        ns "$1" ss -tin dst "$2" | grep -o ' mss:[0-9]*' | head -1 >"$work/from-standin.mss"
        wait)
    mss=$(cut -d: -f2 "$work/from-standin.mss")
    echo "${out:-?} Gbit/s at MSS ${mss:-?}"
}
# member_mtu MTU: u2's and u7's eth0 and their taps at MTU.
member_mtu() {
    local mtu=$1 x
    for x in "h2 arsvc0" "u2 eth0" "h7 arsvc0" "u7 eth0"; do
        # shellcheck disable=SC2086
        set -- $x
        ns "$1" ip link set "$2" mtu "$mtu"
    done
}
# host_bulk HOW: bulk TCP from u7 to u2.arson-2 with 1 and 4 streams, and
# the MSS the connection settled on.
host_bulk() {
    local one four mss
    one=$(ns u7 python3 -I "$probe" bulk 10.84.0.18 5202 --seconds 8 --streams 1 &
        sleep 4
        ns u7 ss -tin dst 10.84.0.18 | grep -o ' mss:[0-9]*' | head -1 >"$work/host-bulk.mss"
        wait)
    four=$(ns u7 python3 -I "$probe" bulk 10.84.0.18 5202 --seconds 8 --streams 4)
    mss=$(cut -d: -f2 "$work/host-bulk.mss")
    finding "bulk TCP from u7 to u2.arson-2 $1: ${one:-?} Gbit/s with 1 stream, ${four:-?} with 4, at MSS ${mss:-?}"
}
peer_path_mtu() { echo "$(field "$1" "$2" path) $(field "$1" "$2" max_packet)"; }

# Stack wg: bulk, a member of lan and eim with egress and a published
# port; peer, another member of lan on arson-1; plain, which joins no
# network and links bulk within the stack.
write_wg_stack() {
    cat >"$stackdir/wg.toml" <<EOF
name = "wg"

[services.bulk]
image = "$PY"
memory = "512M"
vcpus = 2
network = "egress"
publish = ["8080/tcp"]
command = ["python3", "/acc/unit.py", "run", "bulk", "/acc/plan.bulk"]
files = [{ host = "guest", guest = "/acc" }]
links = { plain = ["4600/tcp"] }
networks.lan = { serve = ["4500/tcp", "4500/udp", "5202/tcp"], links = { "u2.arson-2" = ["5202/tcp", "4500/tcp", "4500/udp"], "u7.arson-7" = ["5202/tcp", "4500/tcp"], "peer.arson-1" = ["5202/tcp", "4500/tcp"] } }
networks.eim = { serve = ["4500/tcp", "5202/tcp"], links = { "u3.arson-3" = ["5202/tcp", "4500/tcp"] } }

[services.peer]
image = "$PY"
memory = "512M"
vcpus = 2
command = ["python3", "/acc/unit.py", "run", "peer", "/acc/plan.peer"]
files = [{ host = "guest", guest = "/acc" }]
networks.lan = { serve = ["4500/tcp", "5202/tcp"], links = { "bulk.arson-1" = ["4500/tcp", "5202/tcp"] } }

[services.plain]
image = "$PY"
memory = "256M"
vcpus = 1
command = ["python3", "/acc/unit.py", "run", "plain", "/acc/plan.plain"]
files = [{ host = "guest", guest = "/acc" }]
links = { bulk = ["4600/tcp", "5203/tcp"] }
EOF
    printf 'serve tcp:4500 udp:4500\n%s\nidentity\naddresses\npath u2.arson-2\npath u3.arson-3\nsay done\nwait\n' \
        "$bulk_serves" >"$stackdir/guest/plan.bulk"
    printf 'run sh /acc/serve.sh peer tcp:4500 sink:5202\nsay done\nwait\n' >"$stackdir/guest/plan.peer"
    printf 'run sh /acc/serve.sh plain tcp:4600\nsay done\nwait\n' >"$stackdir/guest/plan.plain"
    cat >"$stackdir/guest/both.sh" <<'EOF'
python3 /acc/mesh-netns-probe.py bulk u2.arson-2 5202 --seconds 10 | sed 's/^/u2.arson-2 /' &
python3 /acc/mesh-netns-probe.py bulk u7.arson-7 5202 --seconds 10 | sed 's/^/u7.arson-7 /'
wait
EOF
    # A plan's directives split on spaces, so what needs a shell, or a
    # listener that outlives its directive, is a script here.
    cat >"$stackdir/guest/serve.sh" <<'EOF'
python3 /acc/mesh-netns-probe.py serve "$@" >/dev/null 2>&1 &
EOF
    cat >"$stackdir/guest/link.py" <<'EOF'
"""The guest's eth0: its MTU, and the features its virtio-net device and
the guest's driver agreed on."""
import glob, os

print("eth0 mtu", open("/sys/class/net/eth0/mtu").read().strip())
names = {0: "CSUM", 1: "GUEST_CSUM", 3: "MTU", 5: "MAC", 7: "GUEST_TSO4", 8: "GUEST_TSO6",
         10: "GUEST_UFO", 11: "HOST_TSO4", 12: "HOST_TSO6", 14: "HOST_UFO", 15: "MRG_RXBUF",
         29: "EVENT_IDX", 32: "VERSION_1"}
for dev in sorted(glob.glob("/sys/bus/virtio/devices/*")):
    if open(os.path.join(dev, "device")).read().strip() == "0x0001":
        bits = open(os.path.join(dev, "features")).read().strip()
        print("virtio-net", " ".join(n for i, n in sorted(names.items()) if i < len(bits) and bits[i] == "1"))
EOF
}

# wg_stack_up: stack wg on arson-1, and bulk's lan address in
# $work/bulk.address.
wg_stack_up() {
    if [ ! -s "$work/bulk.address" ]; then
        write_wg_stack
        ars_pull stack pull -f "$stackdir/wg.toml"
        local since
        since=$(now)
        h1_stack up -f "$stackdir/wg.toml" 2>&1 | tee "$work/up-wg.log" || fail "stack up wg" "failed"
        wait_log_unit wg bulk "$since" 'ACC bulk done' 300 || fail "stack wg's bulk" "it did not boot"
        python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["members"]["lan"]["bulk"]["address"])' \
            "$(state 1)/stacks/addresses.json" >"$work/bulk.address"
    fi
}

# Whether a pair moves into WireGuard and back, as the spec says, under the
# real unit: not how fast members are in it (test_wireguard_throughput).
# [spec:ars:req:network.wireguard/test]
# [spec:ars:req:network.carriage+1/test]
test_wireguard() {
    log "kernel WireGuard on arson-1, under systemd"
    expect "arson-1's mesh has kernel WireGuard: arswg0 on port 7843 + 1" \
        '^\{"device": "arswg0", "mtu": [0-9]+, "port": 7844\}$' \
        python3 -I -c 'import json,sys; print(json.dumps(json.load(open(sys.argv[1]))["wireguard"], sort_keys=True))' "$(status_file 1)"
    expect "arswg0 is a WireGuard device in arsacc-h1" "wireguard" ns h1 ip -d link show arswg0
    soon "arson-1's pair with arson-2, on the 9000-byte LAN, moved into WireGuard" 90 link_is 1 arson-2 wireguard
    soon "and its pair with arson-7: two WireGuard peers at once" 90 link_is 1 arson-7 wireguard
    expect "each after a handshake to the peer's address on the direct path, port 7844" \
        "WireGuard carries arson-2's blocks over 11\.1\.0\.2:7844" mesh_log 1
    expect "arson-7's too" "WireGuard carries arson-7's blocks over 11\.1\.0\.7:7844" mesh_log 1
    expect "the path to arson-2 is direct and carries more than 1472 bytes" '^"direct" [2-9][0-9]{3}$' peer_path_mtu 1 arson-2
    expect "arson-2's blocks route to arswg0 at metric 10, ahead of arsmesh0 at 20" \
        "^arswg0/10 arsmesh0/20 arswg0/30 $" routes_to 1 10.84.0.16/28
    expect "and arson-7's" "^arswg0/10 arsmesh0/20 arswg0/30 $" routes_to 1 10.84.0.112/28
    expect "its pair with arson-3, over the router's 1500-byte link, stays on the carriage" \
        '^"carriage"$' field 1 arson-3 link
    expect "on a direct path that carries no more than 1472 bytes" '^"direct" 1[0-4][0-9]{2}$' peer_path_mtu 1 arson-3
    expect "arson-3's blocks route to arsmesh0 alone" "^arsmesh0/20 $" routes_to 1 10.81.0.48/28
    status_of 1 arson-2 | tee "$work/status-wg.txt" | sed 's/^/INFO  h1 mesh status| /' | tee -a "$results"
    expect "mesh status names the link" "^  link       wireguard$" cat "$work/status-wg.txt"
    wg_stack_up
    local bulk_addr t0 wg0
    bulk_addr=$(cat "$work/bulk.address")
    wg0=$(dev_bytes arswg0)
    expect "u2 -> bulk, a VM on arson-1, on lan" "^bulk saw 10.84.0.18$" send u2 udp "$bulk_addr" 4500
    expect "and a 4000-byte TCP message" "^bulk saw 10.84.0.18$" send u2 tcp "$bulk_addr" 4500 --size 4000 --timeout 5
    detail="arswg0 sent $(($(dev_bytes arswg0) - wg0)) bytes"
    check "the answers to u2 left arson-1 through arswg0" test "$(($(dev_bytes arswg0) - wg0))" -gt 0

    log "WireGuard's port blocked between arson-1 and arson-2"
    t0=$SECONDS
    lan_cut 1 2 "udp dport 7844"
    soon "once WireGuard stops getting through, the pair returns to the carriage" 30 link_is 1 arson-2 carriage
    finding "the pair left WireGuard $((SECONDS - t0)) s after its port was blocked"
    expect "on the same direct path" '^"direct"$' field 1 arson-2 path
    check "arson-7 stays in WireGuard" link_is 1 arson-7 wireguard
    expect "arson-2's blocks route to arsmesh0 alone again" "^arsmesh0/20 $" routes_to 1 10.84.0.16/28
    expect "u2 -> bulk on the carriage" "^bulk saw 10.84.0.18$" send u2 tcp "$bulk_addr" 4500 --size 4000 --timeout 5
    lan_mend
    t0=$SECONDS
    soon "unblocked, WireGuard carries the pair again, after its hold-off" 90 link_is 1 arson-2 wireguard
    finding "the pair was back in WireGuard $((SECONDS - t0)) s after its port was unblocked"

    log "the direct path between arson-1 and arson-2 cut"
    lan_cut 1 2 ""
    t0=$SECONDS
    soon "the pair falls back to the carriage, through the relay" 60 sh -c \
        "[ \"\$(python3 -I '$here/networks-acceptance.py' peer '$(status_file 1)' arson-2 path)\" = '\"relay\"' ] &&
         [ \"\$(python3 -I '$here/networks-acceptance.py' peer '$(status_file 1)' arson-2 link)\" = '\"carriage\"' ]"
    finding "the pair was on the relay $((SECONDS - t0)) s after the cut"
    soon "and so for arson-2" 60 sh -c \
        "[ \"\$(python3 -I '$here/networks-acceptance.py' peer '$(status_file 2)' arson-1 path)\" = '\"relay\"' ] &&
         [ \"\$(python3 -I '$here/networks-acceptance.py' peer '$(status_file 2)' arson-1 link)\" = '\"carriage\"' ]"
    check "arson-7 stays in WireGuard" link_is 1 arson-7 wireguard
    expect "arson-2's blocks route to arsmesh0 alone" "^arsmesh0/20 $" routes_to 1 10.84.0.16/28
    expect "u2 -> bulk on lan, an any network, through the relay" "^bulk saw 10.84.0.18$" \
        send u2 udp "$bulk_addr" 4500 --timeout 3
    expect "u2 -> client on fdb, direct-only: host unreachable at once, from arson-1's block" \
        "^unreachable [0-9]{1,2}\.[0-9]+ from 10\.77\.0\.0 code 1$" send u2 tcp "$(cat "$work/client.address")" 7000
    lan_mend
    t0=$SECONDS
    soon "mended, the path is direct again and WireGuard carries the pair" 120 link_is 1 arson-2 wireguard
    finding "the pair was back in WireGuard $((SECONDS - t0)) s after the cut was mended"
    expect "u2 -> bulk directly again" "^bulk saw 10.84.0.18$" send u2 udp "$bulk_addr" 4500

    log "a killed mesh's arswg0: ExecStopPost under systemd, and a mesh process without it"
    local n
    n=$(restarts)
    check "arswg0 exists before the kill" ns h1 ip link show arswg0
    systemctl kill --kill-whom=main --signal=SIGKILL arsonist-mesh.service
    soon "ExecStopPost removed the arswg0 the killed run left, before the restart" 4 \
        sh -c "! ip netns exec arsacc-h1 ip link show arswg0 >/dev/null 2>&1"
    expect "the unit was between runs meanwhile" "^(deactivating stop-post|activating auto-restart)$" \
        sh -c "echo \$(systemctl show -P ActiveState arsonist-mesh.service) \$(systemctl show -P SubState arsonist-mesh.service)"
    soon "systemd started the mesh again" 30 restarted "$n"
    soon "which made arswg0 anew, with arson-2 in WireGuard again" 90 link_is 1 arson-2 wireguard
    soon "and arson-7" 60 link_is 1 arson-7 wireguard
    stop_mesh 7 h7 KILL
    expect "arson-7's mesh, a process killed the same way, left its arswg0 behind" "wireguard" \
        ns h7 ip -d link show arswg0
    start_mesh 7
    soon "started again, it replaced it and is back in WireGuard with arson-1" 90 link_is 1 arson-7 wireguard
}

# unit_tap UNIT: the tap of stack wg's UNIT on arson-1.
unit_tap() {
    python3 -I -c 'import json,sys; print("arsvc%d" % json.load(open(sys.argv[1]))["stacks"]["wg"][sys.argv[2]])' \
        "$(state 1)/stacks/addresses.json" "$1"
}
# wg_address NETWORK UNIT: the address stack wg's UNIT holds on NETWORK, or
# its stack address with NETWORK "-".
wg_address() {
    python3 -I -c '
import ipaddress, json, sys
d = json.load(open(sys.argv[1]))
if sys.argv[2] == "-":
    print(ipaddress.ip_address("172.31.0.0") + 4 * d["stacks"]["wg"][sys.argv[3]] + 2)
else:
    print(d["members"][sys.argv[2]][sys.argv[3]]["address"])' "$(state 1)/stacks/addresses.json" "$1" "$2"
}
# capture NAME NS DEVICE COUNT FILTER: tcpdump on DEVICE in arsacc-NS of
# the first COUNT packets FILTER matches, in the background, into
# $work/NAME.tcpdump; captured NAME waits for it to have them.
capture() {
    ip netns exec "arsacc-$2" timeout 300 tcpdump -i "$3" -nn -l -v -c "$4" "$5" \
        >"$work/$1.tcpdump" 2>"$work/$1.tcpdump.err" &
    echo $! >"$work/$1.tcpdump.pid"
    wait_until 10 grep -q 'listening on' "$work/$1.tcpdump.err"
}
captured() {
    wait_until 30 sh -c "! kill -0 $(cat "$work/$1.tcpdump.pid") 2>/dev/null" || kill "$(cat "$work/$1.tcpdump.pid")" 2>/dev/null || true
    tr '\n' ' ' <"$work/$1.tcpdump" | sed 's/ \([0-9][0-9]:[0-9][0-9]:\)/\n\1/g'
    echo
}
# run_send PROTO TARGET PORT SIZE TAG [OPTION...]: the plan directive that
# sends a SIZE-byte message tagged TAG to TARGET.
run_send() {
    local proto=$1 target=$2 port=$3 size=$4 tag=$5
    shift 5
    echo "run python3 /acc/mesh-netns-probe.py send $proto $target $port --size $size --tag $tag --timeout 5 $*"
}
# sent TAG: what the send tagged TAG got back, in a plan's output.
sent() { grep -E -- "--tag $1 " | sed 's/.*=> //' | head -1; }

# A member on a host whose network MTU exceeds a tap's (arson-1's, on the
# 9000-byte LAN): its tap and eth0 carry the network's MTU, every other
# route in it keeps 1500, the stack firewall's MSS clamp lets TCP over
# WireGuard use the network's segments, and what does not cross a network
# (egress, a published port, a stack link) still sees 1500 bytes.
# [spec:ars:req:network.guest+1/test]
test_jumbo_members() {
    log "members on a host with a 9000-byte uplink: their taps and eth0 at the network's MTU"
    wg_stack_up
    soon "arson-1's pair with arson-2 is in WireGuard" 90 link_is 1 arson-2 wireguard
    soon "and its pair with arson-3, over a 1500-byte path, is direct" 90 path_is 1 arson-3 direct
    local jumbo=$((LAN_MTU - 86)) bulk_lan bulk_eim bulk_stack plain_stack peer_lan gateway out out_peer out_plain tap
    bulk_lan=$(wg_address lan bulk)
    bulk_eim=$(wg_address eim bulk)
    bulk_stack=$(wg_address - bulk)
    gateway=$(python3 -I -c 'import ipaddress, sys; print(ipaddress.ip_address(sys.argv[1]) - 1)' "$bulk_stack")
    plain_stack=$(wg_address - plain)
    peer_lan=$(wg_address lan peer)
    tap=$(unit_tap bulk)
    expect "bulk's tap carries lan's MTU" " mtu $jumbo " ns h1 ip link show "$tap"
    expect "and so does peer's, another member of lan" " mtu $jumbo " ns h1 ip link show "$(unit_tap peer)"
    expect "plain's, which joins no network, keeps 1500" " mtu 1500 " ns h1 ip link show "$(unit_tap plain)"

    capture syn-wg h1 arswg0 2 "tcp[tcpflags] & tcp-syn != 0 and host 10.84.0.18"
    capture egress h1 eth0 5 "host 12.0.0.1 and (udp or tcp[tcpflags] & tcp-syn != 0)"
    out=$(bulk "run python3 /acc/link.py" "path 12.0.0.1" "path $gateway" "path plain" "path u2.arson-2" "path peer.arson-1" \
        "$(run_send tcp u2.arson-2 4500 8000 wg)" \
        "$(run_send tcp peer.arson-1 4500 8000 same-host)" \
        "run python3 /acc/mesh-netns-probe.py bulk peer.arson-1 5202 --seconds 5 --tcp-info" \
        "$(run_send tcp plain 4600 4000 plain)" \
        "$(run_send tcp 12.0.0.1 7777 4000 egress)" \
        "$(run_send udp 12.0.0.1 7777 4000 fragmented --no-df)" \
        "$(run_send udp 12.0.0.1 7777 4000 unfragmented --df)" \
        "run python3 /acc/mesh-netns-probe.py bulk 12.0.0.1 7778 --seconds 3 --tcp-info" \
        "$(run_send tcp u3.arson-3 4500 4000 mixed)" \
        "run python3 /acc/mesh-netns-probe.py bulk u3.arson-3 5202 --seconds 5 --tcp-info")
    echo "$out" >"$work/jumbo-bulk.log"
    expect "bulk's eth0 carries lan's MTU" "RUN python3 /acc/link.py => 0 eth0 mtu $jumbo " echo "$out"
    expect "its default route keeps 1500: it sends to the internet at 1500" \
        "PATH 12\.0\.0\.1 src=$bulk_stack mtu=1500$" echo "$out"
    expect "and so does its link's own route, to its tap's address" "PATH $gateway src=$bulk_stack mtu=1500$" echo "$out"
    expect "and to plain, in its stack, at 1500" "PATH plain src=$bulk_stack mtu=1500$" echo "$out"
    expect "but to u2.arson-2 at lan's MTU" "PATH u2\.arson-2 src=$bulk_lan mtu=$jumbo$" echo "$out"
    expect "and to peer.arson-1 on the same host" "PATH peer\.arson-1 src=$bulk_lan mtu=$jumbo$" echo "$out"
    finding "bulk's virtio-net device: $(grep -o 'virtio-net [A-Z0-9_ ]*' <<<"$out" | head -1)"

    expect "an 8000-byte TCP message from bulk to u2.arson-2, in WireGuard" "^0 u2 saw $bulk_lan$" sent wg <<<"$out"
    captured syn-wg | sed 's/^/INFO  syn on arswg0| /' | tee -a "$results"
    expect "bulk's SYN to u2.arson-2 leaves arswg0 with MSS $((jumbo - 40)): the MSS clamp, which takes the tap's MTU too, lets lan's through" \
        "$bulk_lan\.[0-9]+ > 10\.84\.0\.18\.[0-9]+: Flags \[S\], .*mss $((jumbo - 40))," captured syn-wg
    expect "u2's answer comes back over arswg0 with the same" \
        "10\.84\.0\.18\.[0-9]+ > $bulk_lan\.[0-9]+: Flags \[S\.\], .*mss $((jumbo - 40))," captured syn-wg
    expect "u2.arson-2 reaches bulk with an 8000-byte message" "^bulk saw 10.84.0.18$" \
        send u2 tcp "$bulk_lan" 4500 --size 8000 --timeout 5

    expect "same host: an 8000-byte message from bulk to peer.arson-1, routed tap to tap" \
        "^0 peer saw $bulk_lan$" sent same-host <<<"$out"
    expect "and bulk TCP between them at lan's segment size" \
        "bulk peer\.arson-1 5202 --seconds 5 --tcp-info => 0 [0-9.]+ mss $((jumbo - 52)) pmtu $jumbo$" echo "$out"
    finding "bulk TCP from bulk to peer.arson-1, both on arson-1: $(grep 'bulk peer.arson-1 5202' <<<"$out" | sed 's/.*=> 0 //') (Gbit/s)"
    out_peer=$(printf '%s\n' "run sh /acc/serve.sh peer tcp:4500 sink:5202" \
        "$(run_send tcp bulk.arson-1 4500 8000 from-peer)" | restart_with peer)
    expect "and from peer.arson-1 to bulk" "^0 bulk saw $peer_lan$" sent from-peer <<<"$out_peer"

    expect "bulk to plain, which joins no network, over their stack link" "^0 plain saw $bulk_stack$" \
        sent plain <<<"$out"
    out_plain=$(printf '%s\n' "run sh /acc/serve.sh plain tcp:4600" "path bulk" \
        "$(run_send tcp bulk 4600 4000 from-plain)" \
        "run python3 /acc/mesh-netns-probe.py bulk bulk 5203 --seconds 3 --tcp-info" | restart_with plain)
    expect "plain to bulk over their link, at 1500" "PATH bulk src=$plain_stack mtu=1500$" echo "$out_plain"
    expect "a 4000-byte message" "^0 bulk saw $plain_stack$" sent from-plain <<<"$out_plain"
    expect "and bulk TCP at a 1500-byte segment size" \
        "bulk bulk 5203 --seconds 3 --tcp-info => 0 [0-9.]+ mss 1448 pmtu 1500$" echo "$out_plain"

    captured egress | sed 's/^/INFO  egress on arson-1'"'"'s eth0| /' | tee -a "$results"
    expect "egress: a 4000-byte TCP message from bulk to 12.0.0.1, translated to arson-1's address" \
        "^0 inet saw 11\.1\.0\.1$" sent egress <<<"$out"
    expect "its SYN leaves arson-1's uplink with MSS 1460" \
        "11\.1\.0\.1\.[0-9]+ > 12\.0\.0\.1\.7777: Flags \[S\], .*mss 1460," captured egress
    # The server's answer to a datagram leaves from its address toward the
    # LAN, not 12.0.0.1, so arson-1 does not take it for a reply; the
    # server's log says what arrived.
    expect "a 4000-byte datagram without DF reaches 12.0.0.1 whole, fragmented in the guest" \
        "^inet udp 7777 from 11\.1\.0\.1 len 4000 tag fragmented$" cat "$work/inet.log"
    expect "in 1500-byte fragments" "flags \[\+\], proto UDP \(17\), length 1500\)" captured egress
    expect "one with DF is refused in the guest, its route's MTU 1500" \
        "^1 .*\[Errno 90\] Message too" sent unfragmented <<<"$out"
    expect "bulk TCP to the internet at a 1500-byte segment size" \
        "bulk 12\.0\.0\.1 7778 --seconds 3 --tcp-info => 0 [0-9.]+ mss 1448 pmtu 1500$" echo "$out"

    capture published h1 eth0 4 "tcp[tcpflags] & tcp-syn != 0 and port 8080"
    expect "published 8080/tcp: a 4000-byte message from the LAN, at 9000 bytes" "^bulk saw 11\.1\.0\.254$" \
        ns lan python3 -I "$probe" send tcp 11.1.0.1 8080 --size 4000 --timeout 5
    expect "and from the internet" "^bulk saw 11\.0\.10\.1$" \
        ns inet python3 -I "$probe" send tcp 11.1.0.1 8080 --size 4000 --timeout 5
    captured published | sed 's/^/INFO  published port on arson-1'"'"'s eth0| /' | tee -a "$results"
    expect "the LAN's SYN offers MSS 8960" "11\.1\.0\.254\.[0-9]+ > 11\.1\.0\.1\.8080: Flags \[S\], .*mss 8960," \
        captured published
    expect "and bulk answers with 1460, from its default route" \
        "11\.1\.0\.1\.8080 > 11\.1\.0\.254\.[0-9]+: Flags \[S\.\], .*mss 1460," captured published

    log "a mixed pair: arson-1 at 9000 bytes, arson-3 behind its 1500-byte path, on the carriage"
    expect "the pair is on the carriage" '^"carriage"$' field 1 arson-3 link
    expect "bulk to u3.arson-3: a 4000-byte message" "^0 u3 saw $bulk_eim$" sent mixed <<<"$out"
    expect "bulk TCP settles on arson-3's segment size" \
        "bulk u3\.arson-3 5202 --seconds 5 --tcp-info => 0 [0-9.]+ mss 1362 pmtu [0-9]+$" echo "$out"
    expect "u3.arson-3 to bulk: a 4000-byte message" "^bulk saw 10\.81\.0\.50$" \
        send u3 tcp "$bulk_eim" 4500 --size 4000 --timeout 5
    finding "bulk TCP from u3.arson-3 to bulk: $(from_standin u3 "$bulk_eim" 1)"
}

# load: the host's load averages, beside a figure taken on a shared host.
load() { echo "load $(cut -d' ' -f1-3 /proc/loadavg)"; }
# vm_round LINK ROUND: bulk TCP between bulk and u2.arson-2 each way, with
# 1 and 4 streams, while LINK carries the pair, as findings. A pair that
# leaves LINK meanwhile, as WireGuard pairs have done under load with
# their path untouched, is noted with the time and measured again once.
vm_round() {
    local link=$1 round=$2 out address attempt
    address=$(cat "$work/bulk.address")
    for attempt in 1 2; do
        soon "round $round: arson-1's pair with arson-2 is on $link" 120 link_is 1 arson-2 "$link"
        local t0
        t0=$(date +%T)
        out=$(bulk "$(measure u2.arson-2 1)" "$(measure u2.arson-2 4)")
        echo "$out" >"$work/bulk-$link-$round.log"
        local back1 back4
        back1=$(from_standin u2 "$address" 1)
        back4=$(from_standin u2 "$address" 4)
        if link_is 1 arson-2 "$link"; then
            finding "round $round, $link: bulk (a VM on arson-1) to u2.arson-2: $(gbit u2.arson-2 1 <<<"$out") Gbit/s with 1 stream, $(gbit u2.arson-2 4 <<<"$out") with 4, at $(segment u2.arson-2 <<<"$out"); u2.arson-2 to bulk: $back1 with 1 stream, $back4 with 4; $(load)"
            return 0
        fi
        finding "round $round, $link: the pair left $link between $t0 and $(date +%T), its path untouched; $(field 1 arson-2 link); measuring again (attempt $attempt)"
        mesh_log 1 | g -E 'back on the iroh carriage|WireGuard carries arson-2' | tail -3 | sed 's/^/INFO  h1 mesh| /' | tee -a "$results"
    done
}

# What members get from WireGuard and from the carriage on the jumbo LAN:
# from a VM on arson-1, bound by Firecracker's network device, each way,
# in rounds that alternate WireGuard and the carriage on the same path,
# and between process hosts, with members at their network's MTU, as
# guests and taps are, and at 1500 bytes, as they were before. Figures,
# with the host's load, not assertions.
test_wireguard_throughput() {
    log "throughput from a VM on arson-1, in WireGuard and on the carriage"
    wg_stack_up
    local out round wg0 mesh0
    for round in $(seq "${ACC_ROUNDS:-2}"); do
        lan_mend 2>/dev/null || true
        vm_round wireguard "$round"
        lan_cut 1 2 "udp dport 7844"
        vm_round carriage "$round"
    done
    lan_mend
    soon "unblocked, the pair is in WireGuard again" 120 link_is 1 arson-2 wireguard
    wg0=$(dev_bytes arswg0)
    mesh0=$(dev_bytes arsmesh0)
    out=$(bulk "$(measure u3.arson-3 1)" "$(measure u3.arson-3 4)" "run sh /acc/both.sh")
    echo "$out" >"$work/bulk-others.log"
    finding "bulk to u3.arson-3 behind its NAT, a 1500-byte path, on the carriage: $(gbit u3.arson-3 1 <<<"$out") Gbit/s with 1 stream, $(gbit u3.arson-3 4 <<<"$out") with 4, at $(segment u3.arson-3 <<<"$out"); $(load)"
    finding "to u2.arson-2 and u7.arson-7 at once, both in WireGuard: $(g 'RUN sh /acc/both.sh' <<<"$out" | sed 's/.*=> 0 //')"
    finding "while it ran, arswg0 sent $(($(dev_bytes arswg0) - wg0)) bytes and arsmesh0 $(($(dev_bytes arsmesh0) - mesh0))"
    detail=$(grep -c ' NOTE  round' "$results" || true)
    check "bulk measured goodput each way in both" grep -q "round ${ACC_ROUNDS:-2}, carriage: bulk" "$results"

    log "the same LAN between process hosts, u7 on arson-7 to u2 on arson-2"
    soon "arson-7's pair with arson-2 is in WireGuard" 60 link_is 7 arson-2 wireguard
    local jumbo=$((LAN_MTU - 86))
    host_bulk "in WireGuard, with members at the network's MTU ($jumbo), as guests and taps are; $(load)"
    member_mtu 1500
    host_bulk "in WireGuard, with members' eth0 and taps at 1500 bytes, as they were before; $(load)"
    lan_cut 2 7 "udp dport 7844"
    soon "with WireGuard's port blocked between them, the pair returns to the carriage" 30 link_is 7 arson-2 carriage
    host_bulk "on the carriage, with members at 1500 bytes; $(load)"
    member_mtu "$jumbo"
    host_bulk "on the carriage, with members at the network's MTU; $(load)"
    lan_mend
    soon "unblocked, it is in WireGuard again" 90 link_is 7 arson-2 wireguard
}

test_down() {
    log "stack down and the mesh's stop on arson-1"
    local client
    client=$(cat "$work/client.address")
    h1_stack down wg --volumes 2>&1 | tee "$work/down.log" || fail "stack down wg" "failed"
    h1_stack down acc --volumes 2>&1 | tee -a "$work/down.log" || fail "stack down acc" "failed"
    detail=$(find "$unitdir" -name 'arsonist-stack@acc:*' -o -name 'arsonist-stack@wg:*')
    check "stack down removed acc's drop-ins and runtime links" test -z "$detail"
    soon "arson-1 withdrew client.arson-1: arson-2's directory drops it" 20 entry_is 2 arson-1 fdb client.arson-1 none
    systemctl stop arsonist-mesh.service
    check "arsmesh0 and arswg0 go with the mesh" \
        sh -c "! ip netns exec arsacc-h1 ip link show arsmesh0 2>/dev/null && ! ip netns exec arsacc-h1 ip link show arswg0 2>/dev/null"
    check "and so do the status file and the control socket" \
        sh -c "! test -e '$(status_file 1)' && ! test -e '$(state 1)/mesh/control.sock'"
    soon "arson-2 heard at once that arson-1 stopped" 3 disconnected 2 arson-1
    expect "mesh status on arson-1 says the mesh is not running" "the mesh is not running" ars 1 mesh status
    systemctl stop arsonist-stack-network.service
    check "stopping arsonist-stack-network.service unloads arson-1's stack firewall" \
        sh -c "! nsenter --net=/run/netns/arsacc-h1 nft list table ip arsonist_stacks >/dev/null 2>&1"
}

test_leftovers() {
    log "what is left in arsacc-h1"
    detail=$(ip netns pids arsacc-h1 | xargs -r ps -o pid=,args= -p)
    check "nothing runs in arsacc-h1 once its units are down" test -z "$detail"
    detail=$(systemctl list-units --all --plain --no-legend 'arsonist*' | g -v ' inactive ')
    check "no arsonist unit is active" test -z "$detail"
}

ACC_TESTS=${ACC_TESTS:-test_versions test_unit test_vms test_nat_eim test_nat_sym test_sendbuf test_relay_ca test_tls test_wireguard test_jumbo_members test_wireguard_throughput test_down test_leftovers}

test_pid=
phase_test() {
    mkdir -p "$work"
    : >"$results"
    local t rc
    for t in $ACC_TESTS; do
        set +e
        (
            set -e
            "$t"
        ) &
        test_pid=$!
        wait "$test_pid"
        rc=$?
        test_pid=
        set -e
        [ "$rc" = 0 ] || fail "$t" "stopped short (exit $rc)"
    done
    local passed failed
    passed=$(grep -c '^PASS' "$results" || true)
    failed=$(grep -c '^FAIL' "$results" || true)
    log "$passed passed, $failed failed; findings:"
    grep '^NOTE' "$results" || true
    [ "$failed" = 0 ]
}

# harness_processes: what still runs from the scratch directory or in an
# arsacc-* namespace, the harness and this process aside.
harness_processes() {
    host_py processes "$ACC_ROOT" "$probe" "${netns_inodes:-}"
}
running() {
    local s
    s=$(sed 's/.*) //' "/proc/$1/stat" 2>/dev/null | cut -d' ' -f1) && [ -n "$s" ] && [ "$s" != Z ]
}
stop_pids() {
    [ $# -gt 0 ] || return 0
    kill "$@" 2>/dev/null || true
    local deadline=$((SECONDS + 15)) p left
    while :; do
        left=()
        for p in "$@"; do running "$p" && left+=("$p"); done
        [ ${#left[@]} -gt 0 ] || return 0
        ((SECONDS < deadline)) || break
        sleep 0.2
    done
    echo "cleanup: killing ${left[*]}, still running 15 s after SIGTERM" >&2
    kill -KILL "${left[@]}" 2>/dev/null || true
    sleep 1
}

phase_cleanup() {
    cleaned=1
    log "cleanup"
    netns_inodes=$(for n in "${namespaces[@]}"; do stat -L -c %i "/run/netns/arsacc-$n" 2>/dev/null || true; done | paste -sd, -)
    if [ -x "$bin" ] && [ -f "$(conf 1)" ] && [ -e /run/netns/arsacc-h1 ]; then
        h1_stack down wg --volumes 2>/dev/null || true
        h1_stack down acc --volumes 2>/dev/null || true
    fi
    local u
    systemctl stop arsonist-mesh.service 2>/dev/null || true
    systemctl stop arsonist-stack-network.service 2>/dev/null || true
    for u in $(systemctl list-units --all --no-legend --plain 'arsonist-stack*' 'arsonist-mesh*' | awk '{print $1}'); do
        systemctl stop "$u" 2>/dev/null || true
    done
    rm -f "$unitdir/arsonist-mesh.service" "$unitdir/arsonist-stack-network.service" "$unitdir/arsonist-stack@.service"
    find "$unitdir/multi-user.target.wants" -maxdepth 1 -name 'arsonist-*' -delete 2>/dev/null || true
    rmdir "$unitdir/multi-user.target.wants" 2>/dev/null || true
    find "$unitdir" -maxdepth 1 -name 'arsonist-*.service.d' -exec rm -rf {} + 2>/dev/null || true
    systemctl daemon-reload
    for u in $(systemctl list-units --all --no-legend --plain 'arsonist-*' | awk '{print $1}'); do
        systemctl reset-failed "$u" 2>/dev/null || true
    done
    local pids=() n
    for n in "${namespaces[@]}"; do
        if [ -e "/run/netns/arsacc-$n" ]; then
            # shellcheck disable=SC2207
            pids+=($(ip netns pids "arsacc-$n"))
        fi
    done
    # shellcheck disable=SC2207
    pids+=($(harness_processes | awk '{print $1}'))
    stop_pids "${pids[@]}"
    for n in "${namespaces[@]}"; do
        if [ -e "/run/netns/arsacc-$n" ]; then ip netns del "arsacc-$n"; fi
    done
    # systemd drops the namespaces' mount units a moment after they go.
    wait_until 20 sh -c "! systemctl list-units --all --plain --no-legend | grep -q arsacc" || true
    if [ -n "${ACC_SAVE:-}" ] && [ -d "$work" ]; then
        mkdir -p "$ACC_SAVE"
        cp -a "$work/." "$ACC_SAVE/"
    fi
    local before=
    [ -f "$ACC_ROOT/snapshot.before" ] && before=$(cat "$ACC_ROOT/snapshot.before")
    if [ "$keep" = 0 ]; then rm -rf "$ACC_ROOT"; fi
    local left rc=0
    left=$(harness_processes)
    if [ -n "$left" ]; then
        printf 'cleanup: still running:\n%s\n' "$left" >&2
        rc=1
    fi
    if [ -n "$before" ]; then
        local after diff docker ours m
        # Modules the run's tc and nft loaded on demand, if nothing uses them.
        # The namespaces' tables go a moment after the namespaces, so a
        # module they used may still be held for a few seconds.
        for m in sch_tbf nft_meta_bridge; do
            if grep -qx "module $m" <<<"$before" || ! grep -q "^$m " /proc/modules; then continue; fi
            if wait_until 15 sh -c "awk -v m=$m '\$1 == m && \$3 == 0 {f = 1} END {exit !f}' /proc/modules && rmmod $m"; then
                echo "cleanup: unloaded $m, which the run loaded"
            fi
        done
        after=$(host_py snapshot)
        diff=$(diff <(echo "$before") <(echo "$after") | grep '^[<>]' || true)
        # Docker's own veths and rules come and go with its containers.
        docker=$( (echo "$before"; echo "$after") | awk '$1 == "link" && $6 ~ /^(docker0|br-)/ {print $2}' | sort -u | paste -sd'|' -)
        ours=$(grep -viE "${docker:+$docker|}docker" <<<"$diff" || true)
        [ -z "${ACC_SAVE:-}" ] || echo "$diff" >"$ACC_SAVE/snapshot.diff"
        if [ -z "$diff" ]; then
            echo "cleanup: the host's snapshot is as it was before the run"
        elif [ -z "$ours" ]; then
            echo "cleanup: the host's snapshot is as it was before the run, but for $(wc -l <<<"$diff") line(s) about Docker's own veths and rules (${docker:-none}), which its containers changed"
        else
            printf 'cleanup: the host differs from its snapshot before the run:\n%s\n' "$ours"
            rc=1
        fi
    fi
    [ ! -e "$ACC_ROOT" ] || [ "$keep" = 1 ] || { echo "cleanup: $ACC_ROOT is still there" >&2; rc=1; }
    return "$rc"
}

cleaned=0
on_exit() {
    local code=$?
    if [ "$code" != 0 ] && [ "$keep" = 0 ] && [ "$cleaned" = 0 ] &&
        [[ " ${phases[*]} " == *" cleanup "* ]]; then
        phase_cleanup || true
    fi
    exit "$code"
}
interrupted() {
    trap '' HUP INT TERM
    if [ -n "$test_pid" ]; then
        echo "interrupted; stopping $test_pid, the test running, and all it started" >&2
        # shellcheck disable=SC2046
        stop_pids "$test_pid" $(host_py descendants "$test_pid")
    fi
    exit "$1"
}
trap on_exit EXIT
trap 'interrupted 129' HUP
trap 'interrupted 130' INT
trap 'interrupted 143' TERM

for phase in "${phases[@]}"; do
    case "$phase" in
    setup) phase_setup ;;
    test) phase_test ;;
    cleanup) phase_cleanup ;;
    esac
done
