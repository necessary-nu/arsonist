#!/usr/bin/env bash
# Loads the slot table and the stack table with real `arsonist network up`
# and `arsonist stack network up` for a host in two stack networks, in an
# unprivileged user and network namespace, and sends real traffic between
# namespaces standing in for the internet, a slot, three stack units and a
# member host on the far side of the mesh, to check what the tables let
# through. Then it deletes rules one at a time, or a check's every layer,
# from the loaded tables, to show that each check fails without them.
# Needs no root: run it as an ordinary user with unshare, nft, iproute2
# and Python 3.12 or later.
#
# Like stack-netns-test.sh, it runs as init of a PID namespace of its own,
# so that however it ends the kernel kills every process it started.
#
#   scripts/network-netns-test.sh [path/to/arsonist]
#
# This host is arson-1; all addresses are made up.
#
#   internet ns  eth0 11.0.0.2/24, 12.0.0.1 public, 10.77.0.200 an address
#                of network fdb no block holds
#   host ns      vmbr0 11.0.0.1/24, default via 11.0.0.2
#                arsonist0 172.30.0.1/30 -> slot   172.30.0.2
#                arsvc0    172.31.0.1/30 -> fdb    172.31.0.2   stack fdb
#                                          fdb.arson-1   10.77.0.1 (fdb)
#                                          fdb.arson-1   10.79.0.1 (spare)
#                arsvc1    172.31.0.5/30 -> server 172.31.0.6   stack cicada, egress
#                                          server.arson-1 10.77.0.2 (fdb)
#                arsvc2    172.31.0.9/30 -> web    172.31.0.10  stack plain
#                                          web.arson-1   10.79.0.2 (spare)
#                arsmesh0  TUN, mtu 1300 -> remote: arson-2's members over a
#                                          relay that checks nothing
#                                          fdb-3.arson-2 10.77.0.17
#                                          fdb-4.arson-2 10.77.0.18
#
#   network fdb   10.77.0.0/24: arson-1 10.77.0.0/28, arson-2 10.77.0.16/28,
#                 arson-3 10.77.0.32/28
#   network spare 10.79.0.0/24: arson-1 10.79.0.0/29
#
#   fdb.arson-1    serves 4500/tcp, 4500/udp; links server.arson-1 8080/tcp,
#                  fdb-3.arson-2 4500/tcp; on spare links web.arson-1 6379/tcp
#   server.arson-1 serves 8080/tcp, 9000/tcp; links fdb.arson-1 4500/tcp,
#                  4501/tcp, 4500/udp, fdb-3.arson-2 4500/tcp
#   web.arson-1    serves 6379/tcp on spare
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
bin=$(realpath "${1:-$here/../target/debug/arsonist}")
probe="$here/netns-probe.py"
mesh="$here/netns-mesh.py"
export PATH="/usr/sbin:/sbin:$PATH"

if [ "${NETWORK_NETNS_INNER:-}" != 1 ]; then
    # --kill-child stops the script if unshare itself is killed.
    exec env NETWORK_NETNS_INNER=1 unshare --user --map-root-user --net --pid --mount-proc \
        --kill-child=TERM -- "$0" "$bin"
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
# As init, the shell would ignore any signal it does not trap.
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

# No reverse-path filtering by the kernel anywhere, so that the firewall
# alone stops spoofed sources and every listener hears whatever arrives.
for c in all default; do echo 0 >"/proc/sys/net/ipv4/conf/$c/rp_filter"; done
newns() {
    unshare --net sleep 1000000 </dev/null >/dev/null 2>&1 &
    local pid=$!
    while [ "$(readlink "/proc/$pid/ns/net")" = "$(readlink /proc/self/ns/net)" ]; do
        sleep 0.01
    done
    in_ns "$pid" sh -c 'for c in all default; do echo 0 >/proc/sys/net/ipv4/conf/$c/rp_filter; done'
    eval "$1=$pid"
}
in_ns() {
    local pid=$1
    shift
    nsenter --target "$pid" --net -- "$@"
}
# veth HOST_NAME NS HOST_CIDR GUEST_CIDR GATEWAY
veth() {
    ip link add "$1" type veth peer name eth0 netns "$2"
    ip addr add "$3" dev "$1"
    ip link set "$1" up
    in_ns "$2" ip addr add "$4" dev eth0
    in_ns "$2" ip link set lo up
    in_ns "$2" ip link set eth0 up
    in_ns "$2" ip route add default via "$5"
}
# member NS GATEWAY NETWORK_SUBNET ADDRESS: what a member's guest carries
# for a network: its address on eth0 and the subnet through its gateway.
member() {
    in_ns "$1" ip addr add "$4/32" dev eth0
    in_ns "$1" ip route add "$3" via "$2" src "$4"
}

newns inet
newns slot
newns fdb
newns server
newns web
newns remote

ip link set lo up
ip link add vmbr0 type veth peer name eth0 netns "$inet"
ip addr add 11.0.0.1/24 dev vmbr0
ip -6 addr add fd0f::1/64 dev vmbr0 nodad
ip link set vmbr0 up
ip route add default via 11.0.0.2
in_ns "$inet" ip link set lo up
in_ns "$inet" ip addr add 11.0.0.2/24 dev eth0
in_ns "$inet" ip -6 addr add fd0f::2/64 dev eth0 nodad
in_ns "$inet" ip link set eth0 up
for a in 12.0.0.1 10.77.0.200; do in_ns "$inet" ip addr add "$a/32" dev lo; done
# Were anything to leak, its answers would find their way back.
for to in 172.31.0.0/24 10.77.0.0/24 10.79.0.0/24 172.30.0.0/16; do
    in_ns "$inet" ip route add "$to" via 11.0.0.1
done
in_ns "$inet" ip -6 route add fd0e::/64 via fd0f::1
echo 1 >/proc/sys/net/ipv6/conf/all/forwarding

veth arsonist0 "$slot" 172.30.0.1/30 172.30.0.2/30 172.30.0.1
veth arsvc0 "$fdb" 172.31.0.1/30 172.31.0.2/30 172.31.0.1
veth arsvc1 "$server" 172.31.0.5/30 172.31.0.6/30 172.31.0.5
veth arsvc2 "$web" 172.31.0.9/30 172.31.0.10/30 172.31.0.9
member "$fdb" 172.31.0.1 10.77.0.0/24 10.77.0.1
member "$fdb" 172.31.0.1 10.79.0.0/24 10.79.0.1
member "$server" 172.31.0.5 10.77.0.0/24 10.77.0.2
member "$web" 172.31.0.9 10.79.0.0/24 10.79.0.2

digest=sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
mkdir -p "$work/state/stacks/fdb" "$work/state/stacks/cicada" "$work/state/stacks/plain"
cat >"$work/config.toml" <<EOF
state_dir = "$work/state"
[network]
subnet = "172.30.0.0/16"
[stacks]
kernel = "example.org/kernel@$digest"
subnet = "172.31.0.0/24"
[mesh]
name = "arson-1"
[mesh.hosts]
arson-2 = "$(printf 'b2%.0s' $(seq 32))"
arson-3 = "$(printf 'c4%.0s' $(seq 32))"
[networks.fdb]
subnet = "10.77.0.0/24"
transport = "direct"
hosts = { arson-1 = "10.77.0.0/28", arson-2 = "10.77.0.16/28", arson-3 = "10.77.0.32/28" }
[networks.spare]
subnet = "10.79.0.0/24"
transport = "any"
hosts = { arson-1 = "10.79.0.0/29" }
EOF
cat >"$work/state/stacks/fdb/stack.json" <<EOF
{
  "name": "fdb",
  "services": {
    "fdb": {
      "image": "example.org/fdb@$digest",
      "networks": {
        "fdb": {
          "serve": ["4500/tcp", "4500/udp"],
          "links": { "server.arson-1": ["8080/tcp"], "fdb-3.arson-2": ["4500/tcp"] }
        },
        "spare": { "links": { "web.arson-1": ["6379/tcp"] } }
      }
    }
  }
}
EOF
cat >"$work/state/stacks/cicada/stack.json" <<EOF
{
  "name": "cicada",
  "services": {
    "server": {
      "image": "example.org/server@$digest",
      "network": "egress",
      "networks": {
        "fdb": {
          "serve": ["8080/tcp", "9000/tcp"],
          "links": {
            "fdb.arson-1": ["4500/tcp", "4501/tcp", "4500/udp"],
            "fdb-3.arson-2": ["4500/tcp"]
          }
        }
      }
    }
  }
}
EOF
cat >"$work/state/stacks/plain/stack.json" <<EOF
{
  "name": "plain",
  "services": {
    "web": {
      "image": "example.org/web@$digest",
      "networks": { "spare": { "serve": ["6379/tcp"] } }
    }
  }
}
EOF
held() { echo "{ \"address\": \"$1\", \"stack\": \"$2\", \"unit\": \"$3\" }"; }
cat >"$work/state/stacks/addresses.json" <<EOF
{
  "stacks": { "fdb": { "fdb": 0 }, "cicada": { "server": 1 }, "plain": { "web": 2 } },
  "members": {
    "fdb": { "fdb": $(held 10.77.0.1 fdb fdb), "server": $(held 10.77.0.2 cicada server) },
    "spare": { "fdb": $(held 10.79.0.1 fdb fdb), "web": $(held 10.79.0.2 plain web) }
  }
}
EOF
# What the directory will resolve: arson-2's members, and one that claims
# arson-2's name from inside this host's block, which must be ignored.
cat >"$work/state/stacks/directory.json" <<EOF
{ "fdb": { "fdb-3.arson-2": "10.77.0.17", "fdb-4.arson-2": "10.77.0.18", "server.arson-2": "10.77.0.3" } }
EOF

# The mesh's device, and arson-2 behind it.
python3 -I "$mesh" "/proc/$remote/ns/net" "$work/mesh.log" >"$work/mesh.out" 2>&1 &
for _ in $(seq 50); do
    grep -q ready "$work/mesh.out" 2>/dev/null && break
    sleep 0.1
done
ip link set arsmesh0 mtu 1300 up
ip -6 addr add fd0e::1/64 dev arsmesh0 nodad
in_ns "$remote" ip link set lo up
in_ns "$remote" ip link set arsmesh0 mtu 1300 up
in_ns "$remote" ip -6 addr add fd0e::2/64 dev arsmesh0 nodad
in_ns "$remote" ip -6 route add default dev arsmesh0
for a in 10.77.0.17 10.77.0.18; do in_ns "$remote" ip addr add "$a/32" dev lo; done
in_ns "$remote" ip route add default dev arsmesh0 src 10.77.0.17

arsonist() { "$bin" --config "$work/config.toml" "$@"; }
arsonist network up
arsonist stack network up
nft list ruleset >"$work/ruleset.nft"
# restore: loads the tables whole again, as they were before the mutations,
# and fails, saying so, if they are not.
restore() {
    arsonist network up >/dev/null 2>&1
    arsonist stack network up >/dev/null 2>&1
    if ! nft list ruleset | cmp -s - "$work/ruleset.nft"; then
        failed=$((failed + 1))
        say FAIL "the tables did not load as they were before"
    fi
}

host=$$
serve() {
    local pid=$1 name=$2
    shift 2
    in_ns "$pid" python3 -I "$probe" serve "$name" "$@" >"$work/$name.log" 2>&1 &
}
serve "$inet" inet tcp:7777 udp:12.0.0.1:7777 udp:10.77.0.200:7777 tcp6:7777 udp6:7777
serve "$host" host tcp:7000 tcp6:7000
serve "$slot" slot tcp:22
serve "$fdb" fdb tcp:4500 tcp:4501 tcp:4502 udp:4500
serve "$server" server tcp:8080 tcp:9000
serve "$web" web tcp:6379 udp:6379 tcp:8080
serve "$remote" remote tcp:10.77.0.17:4500 tcp:10.77.0.17:4501 tcp:10.77.0.18:4500
for name in inet host slot fdb server web remote; do
    for _ in $(seq 50); do
        grep -q listening "$work/$name.log" 2>/dev/null && break
        sleep 0.1
    done
done

# Each check prints PASS or FAIL and returns whether it passed.
say() { printf '%-5s %s\n' "$1" "$2"; }
# reach FROM DESCRIPTION EXPECTED_PEER PROTO HOST PORT [probe options]
reach() {
    local pid=$1 what=$2 peer=$3 out
    shift 3
    out=$(in_ns "$pid" python3 -I "$probe" connect "$@")
    case "$out" in
    *" saw $peer") say PASS "$what (seen from $peer)" ;;
    *) say FAIL "$what: got $out" && return 1 ;;
    esac
}
# blocked FROM DESCRIPTION PROTO HOST PORT [probe options]
blocked() {
    local pid=$1 what=$2 out
    shift 2
    out=$(in_ns "$pid" python3 -I "$probe" connect "$@")
    if [ "$out" = BLOCKED ]; then say PASS "$what: dropped"; else say FAIL "$what: got $out" && return 1; fi
}
# dropped FROM DESCRIPTION LOG LINE PROTO HOST PORT [probe options]: no
# answer, and the listener's LOG gains no LINE.
dropped() {
    local pid=$1 what=$2 log="$work/$3.log" line=$4 before after out
    shift 4
    before=$(grep -c -- "$line\$" "$log" || true)
    out=$(in_ns "$pid" python3 -I "$probe" connect "$@")
    sleep 0.2
    after=$(grep -c -- "$line\$" "$log" || true)
    if [ "$out" = BLOCKED ] && [ "$before" = "$after" ]; then
        say PASS "$what: dropped"
    else
        say FAIL "$what: $out, and $3 logged $((after - before)) x '$line'" && return 1
    fi
}
# through_mesh DESCRIPTION PATTERN CHECK...: CHECK passes and the mesh
# relayed a packet matching PATTERN while it ran.
through_mesh() {
    local what=$1 pattern=$2 mark
    shift 2
    mark=$(wc -l <"$work/mesh.log")
    "$@" || return 1
    if tail -n +"$((mark + 1))" "$work/mesh.log" | grep -qE -- "$pattern"; then
        say PASS "$what: the mesh carried '$pattern'"
    else
        say FAIL "$what: the mesh carried no '$pattern': $(tail -n +"$((mark + 1))" "$work/mesh.log" | tr '\n' ';')" && return 1
    fi
}
# not_through_mesh DESCRIPTION PATTERN CHECK...: CHECK passes and the mesh
# relayed nothing matching PATTERN while it ran.
not_through_mesh() {
    local what=$1 pattern=$2 mark
    shift 2
    mark=$(wc -l <"$work/mesh.log")
    "$@" || return 1
    sleep 0.2
    if tail -n +"$((mark + 1))" "$work/mesh.log" | grep -qE -- "$pattern"; then
        say FAIL "$what: the mesh carried '$pattern'" && return 1
    else
        say PASS "$what: nothing like '$pattern' crossed the mesh"
    fi
}
# injected: a datagram from arson-2's member opens a flow to fdb's served
# UDP port, and the server, spoofing that member's address and port, tries
# to slip a datagram into the flow from its own tap.
injected() {
    reach "$remote" "remote 10.77.0.17:40000 -> fdb:4500/udp (served)" 10.77.0.17 \
        udp 10.77.0.1 4500 --sport 40000 >/dev/null || return 1
    spoofing "$server" 10.77.0.17 \
        dropped "$server" "server as 10.77.0.17:40000 -> fdb:4500/udp, into remote's flow" \
        fdb "udp 4500 from 10.77.0.17" udp 10.77.0.1 4500 --source 10.77.0.17 --sport 40000
}
# spoofing PID ADDRESS CHECK...: CHECK, with ADDRESS to send from in PID's
# namespace only while it runs, since it shadows the real one.
spoofing() {
    local pid=$1 address=$2 status=0
    shift 2
    in_ns "$pid" ip addr add "$address/32" dev lo
    "$@" || status=1
    in_ns "$pid" ip addr del "$address/32" dev lo
    return $status
}

passed=0
failed=0
check() {
    if "$@"; then passed=$((passed + 1)); else failed=$((failed + 1)); fi
}

echo "== routes"
routed() {
    if ip -4 route show | grep -q "^$1 "; then
        say PASS "stack network up routed $1"
    else
        say FAIL "no route $1: $(ip -4 route show | tr '\n' ';')" && return 1
    fi
}
own_blocks_unrouted() {
    if ip -4 route show | grep -qE "^10\.(77|79)\.0\.0/(28|29) "; then
        say FAIL "this host's own block is routed: $(ip -4 route show | tr '\n' ';')" && return 1
    else
        say PASS "this host's own blocks are routed nowhere but to members' taps"
    fi
}
for route in "10.77.0.1 dev arsvc0" "10.79.0.1 dev arsvc0" "10.77.0.2 dev arsvc1" \
    "10.79.0.2 dev arsvc2" "10.77.0.16/28 dev arsmesh0" "10.77.0.32/28 dev arsmesh0"; do
    check routed "$route"
done
check own_blocks_unrouted

echo "== members on this host, both ways"
check not_through_mesh "same host" "10\.77\.0\.[12] > 10\.77\.0\.[12] " \
    reach "$server" "server -> fdb:4500/tcp (linked, served)" 10.77.0.2 tcp 10.77.0.1 4500
check reach "$server" "server -> fdb:4500/udp (linked, served)" 10.77.0.2 udp 10.77.0.1 4500
check blocked "$server" "server -> fdb:4501/tcp (linked, not served)" tcp 10.77.0.1 4501
check blocked "$server" "server -> fdb:4502/tcp (neither)" tcp 10.77.0.1 4502
check reach "$fdb" "fdb -> server:8080/tcp (linked, served)" 10.77.0.1 tcp 10.77.0.2 8080
check blocked "$fdb" "fdb -> server:9000/tcp (served, not linked)" tcp 10.77.0.2 9000
check reach "$fdb" "fdb -> web:6379 on spare (linked, served)" 10.79.0.1 tcp 10.79.0.2 6379
check blocked "$fdb" "fdb as its fdb address -> web:6379 on spare" tcp 10.79.0.2 6379 --source 10.77.0.1
check dropped "$fdb" "fdb as its fdb address -> web:6379/udp on spare" web "udp 6379 from 10.77.0.1" \
    udp 10.79.0.2 6379 --source 10.77.0.1
check blocked "$server" "server (not on spare) -> web:6379" tcp 10.79.0.2 6379
check blocked "$web" "web (not on fdb) -> fdb:4500" tcp 10.77.0.1 4500
check spoofing "$web" 10.77.0.2 \
    blocked "$web" "web as server (10.77.0.2) -> fdb:4500" tcp 10.77.0.1 4500 --source 10.77.0.2
check spoofing "$web" 10.77.0.3 \
    blocked "$web" "web as an unassigned member address -> fdb:4500" tcp 10.77.0.1 4500 --source 10.77.0.3
check blocked "$fdb" "fdb as its fdb address -> server's stack address:8080" tcp 172.31.0.6 8080 --source 10.77.0.1
check blocked "$server" "server's stack address -> fdb's member address:4500" tcp 10.77.0.1 4500 --source 172.31.0.6
check injected

echo "== members on arson-2, through the mesh"
check through_mesh "link out, MSS clamped to the route" "^out 10\.77\.0\.2 > 10\.77\.0\.17 tcp 4500 S mss 1260$" \
    reach "$server" "server -> fdb-3.arson-2:4500/tcp (linked)" 10.77.0.2 tcp 10.77.0.17 4500
check reach "$fdb" "fdb -> fdb-3.arson-2:4500/tcp (linked)" 10.77.0.1 tcp 10.77.0.17 4500
check not_through_mesh "unlinked port" "tcp 4501 " \
    blocked "$server" "server -> fdb-3.arson-2:4501/tcp (not linked)" tcp 10.77.0.17 4501
check blocked "$server" "server -> fdb-4.arson-2:4500/tcp (not linked)" tcp 10.77.0.18 4500
check not_through_mesh "a non-member" "^out 172\.31\.0\.10 " \
    blocked "$web" "web (not on fdb) -> fdb-3.arson-2:4500" tcp 10.77.0.17 4500
check through_mesh "served port in, MSS of the answer clamped" "^out 10\.77\.0\.1 > 10\.77\.0\.17 tcp [0-9]+ SA mss 1260$" \
    reach "$remote" "fdb-3.arson-2 -> fdb:4500/tcp (served)" 10.77.0.17 tcp 10.77.0.1 4500
check reach "$remote" "fdb-3.arson-2 -> server:9000/tcp (served)" 10.77.0.17 tcp 10.77.0.2 9000
check blocked "$remote" "fdb-3.arson-2 -> fdb:4502/tcp (not served)" tcp 10.77.0.1 4502
check blocked "$remote" "fdb-3.arson-2 -> server's stack address:8080" tcp 172.31.0.6 8080
check blocked "$remote" "fdb-3.arson-2 -> web:6379 on spare" tcp 10.79.0.2 6379
check spoofing "$remote" 10.77.0.2 \
    dropped "$remote" "arson-2 as server (10.77.0.2), this host's block -> fdb:4500/udp" \
    fdb "udp 4500 from 10.77.0.2" udp 10.77.0.1 4500 --source 10.77.0.2
check spoofing "$remote" 10.77.0.200 \
    blocked "$remote" "arson-2 as 10.77.0.200, in no block -> fdb:4500" \
    tcp 10.77.0.1 4500 --source 10.77.0.200

echo "== slots and sandbox runs"
check reach "$host" "control: host -> slot:22" 172.30.0.1 tcp 172.30.0.2 22
check blocked "$slot" "slot -> fdb's member address:4500" tcp 10.77.0.1 4500
check dropped "$slot" "slot -> fdb's member address:4500/udp" fdb "udp 4500 from 172.30.0.2" \
    udp 10.77.0.1 4500
check not_through_mesh "a slot" "^out 172\.30\.0\.2 " \
    blocked "$slot" "slot -> fdb-3.arson-2:4500/udp" udp 10.77.0.17 4500
check blocked "$fdb" "fdb as its member address -> slot:22" tcp 172.30.0.2 22 --source 10.77.0.1
check blocked "$remote" "fdb-3.arson-2 -> slot:22" tcp 172.30.0.2 22

echo "== the host"
check reach "$inet" "control: internet -> host:7000" 11.0.0.2 tcp 11.0.0.1 7000
check blocked "$fdb" "fdb as its member address -> its tap's host address:7000" \
    tcp 172.31.0.1 7000 --source 10.77.0.1
check blocked "$server" "server as its member address -> host:7000" tcp 11.0.0.1 7000 --source 10.77.0.2
check blocked "$remote" "fdb-3.arson-2 -> host:7000" tcp 11.0.0.1 7000
check blocked "$remote" "fdb-3.arson-2 -> fdb's tap's host address:7000" tcp 172.31.0.1 7000
check blocked "$remote" "arson-2 -> host [fd0e::1]:7000 over the mesh" tcp fd0e::1 7000

echo "== the uplink and the internet"
check reach "$server" "control: server (egress) -> internet:7777/udp" 11.0.0.1 udp 12.0.0.1 7777
check dropped "$server" "server (egress) as its member address -> internet:7777/udp" \
    inet "udp 7777 from 10.77.0.2" udp 12.0.0.1 7777 --source 10.77.0.2
check dropped "$fdb" "fdb -> 10.77.0.200 (fdb's subnet, no block), routed to the uplink" \
    inet "udp 7777 from 10.77.0.1" udp 10.77.0.200 7777
check dropped "$remote" "fdb-3.arson-2 -> internet:7777/udp" inet "udp 7777 from 10.77.0.17" \
    udp 12.0.0.1 7777
check dropped "$remote" "arson-2 -> internet [fd0f::2]:7777/udp over the mesh" \
    inet "udp6 7777 from fd0e::2" udp fd0f::2 7777

echo "== a member whose route went missing is not reached through the mesh"
ip route del 10.77.0.1/32 dev arsvc0
ip route add 10.77.0.0/28 dev arsmesh0
check not_through_mesh "misrouted" "> 10\.77\.0\.1 " \
    blocked "$server" "server -> fdb:4500 with fdb's block misrouted into the mesh" tcp 10.77.0.1 4500
ip route del 10.77.0.0/28 dev arsmesh0
arsonist stack network up >/dev/null 2>&1
check reach "$server" "server -> fdb:4500 once stack network up routes it again" 10.77.0.2 tcp 10.77.0.1 4500

echo "$passed passed, $failed failed"
[ -n "${NETWORK_NETNS_DUMP:-}" ] && nft -a list ruleset >"$NETWORK_NETNS_DUMP"

# rules SPEC: the handles of the rules SPEC names: FAMILY TABLE CHAIN::TEXT,
# the rules of that chain whose listing contains TEXT.
rules() {
    # shellcheck disable=SC2086
    nft -a list chain ${1%%::*} | grep -F -- "${1#*::}" | sed -n 's/.* # handle \([0-9]*\)$/\1/p'
}
# names SPEC: fails, saying so, unless SPEC names a rule of the loaded tables.
names() {
    [ -n "$(rules "$1")" ] || {
        echo "no rule of ${1%%::*} contains: ${1#*::}"
        return 1
    }
}
# without SPEC...: deletes, from the loaded tables, every rule each SPEC
# names. Fails unless each SPEC names at least one and the ruleset changed:
# a SPEC written for a listing that has since changed names nothing, and
# would leave the check it guards passing for no reason.
without() {
    local spec handle before
    before=$(nft list ruleset)
    for spec in "$@"; do
        names "$spec" || return 1
        for handle in $(rules "$spec"); do
            # shellcheck disable=SC2086
            nft delete rule ${spec%%::*} handle "$handle" || return 1
        done
    done
    if [ "$(nft list ruleset)" = "$before" ]; then
        echo "deleting the rules they name changed nothing"
        return 1
    fi
}
killed=0
alive=0
hollow=0
# mutant DESCRIPTION SPEC... -- CHECK...: CHECK must fail without the rules
# the SPECs name. The tables are loaded whole again after.
mutant() {
    local what=$1 specs=() out=""
    shift
    while [ "$1" != -- ]; do
        specs+=("$1")
        shift
    done
    shift
    if ! out=$(without "${specs[@]}"); then
        hollow=$((hollow + 1))
        say HOLLOW "without $what: $(tail -1 <<<"$out")"
    elif ! out=$("$@" 2>&1); then
        killed=$((killed + 1))
        say GONE "without $what: $(tail -1 <<<"$out")"
    else
        alive=$((alive + 1))
        say ALIVE "without $what the check still passes: $(tail -1 <<<"$out")"
    fi
    restore
}
# layers DESCRIPTION SPEC... -- CHECK...: CHECK must fail without all the
# rules the SPECs name, and pass with any one of them left alone.
layers() {
    local what=$1 specs=() i out
    shift
    while [ "$1" != -- ]; do
        specs+=("$1")
        shift
    done
    shift
    mutant "$what (all ${#specs[@]} layers)" "${specs[@]}" -- "$@"
    for i in "${!specs[@]}"; do
        local others=("${specs[@]:0:i}" "${specs[@]:i+1}")
        if ! out=$(names "${specs[i]}") || ! out=$(without "${others[@]}"); then
            hollow=$((hollow + 1))
            say HOLLOW "$what with only ${specs[i]#*::}: $(tail -1 <<<"$out")"
        elif out=$("$@" 2>&1); then
            killed=$((killed + 1))
            say HOLDS "$what with only ${specs[i]#*::}"
        else
            alive=$((alive + 1))
            say ALIVE "$what with only ${specs[i]#*::} fails: $(tail -1 <<<"$out")"
        fi
        restore
    done
}

st="ip arsonist_stacks"
slots="ip arsonist"
all="{ 10.77.0.0/24, 10.79.0.0/24 }"
# The mesh's devices, as nft lists the set the rules name them by.
mesh='{ "arswg0", "arsmesh0" }'
echo "== each rule a check depends on"
mutant "server's link to fdb" "$st network_links::ip saddr 10.77.0.2 ip daddr 10.77.0.1 tcp dport" \
    -- reach "$server" "server -> fdb:4500/tcp" 10.77.0.2 tcp 10.77.0.1 4500
mutant "server's UDP link to fdb" "$st network_links::ip saddr 10.77.0.2 ip daddr 10.77.0.1 udp dport" \
    -- reach "$server" "server -> fdb:4500/udp" 10.77.0.2 udp 10.77.0.1 4500
mutant "fdb's served TCP port, for a member on this host" \
    "$st network_serve::ip daddr 10.77.0.1 iifname { \"arswg0\", \"arsvc1\", \"arsmesh0\" } ip saddr 10.77.0.0/24 tcp dport 4500" \
    -- reach "$server" "server -> fdb:4500/tcp" 10.77.0.2 tcp 10.77.0.1 4500
mutant "fdb's served TCP port, for a member through the mesh" \
    "$st network_serve::ip daddr 10.77.0.1 iifname { \"arswg0\", \"arsvc1\", \"arsmesh0\" } ip saddr 10.77.0.0/24 tcp dport 4500" \
    -- reach "$remote" "fdb-3.arson-2 -> fdb:4500/tcp" 10.77.0.17 tcp 10.77.0.1 4500
mutant "fdb's link to server" "$st network_links::ip saddr 10.77.0.1 ip daddr 10.77.0.2 tcp dport 8080" \
    -- reach "$fdb" "fdb -> server:8080/tcp" 10.77.0.1 tcp 10.77.0.2 8080
mutant "server's served ports" "$st network_serve::oifname \"arsvc1\" ip daddr 10.77.0.2" \
    -- reach "$remote" "fdb-3.arson-2 -> server:9000/tcp" 10.77.0.17 tcp 10.77.0.2 9000
mutant "fdb's link on spare" "$st network_links::ip saddr 10.79.0.1 ip daddr 10.79.0.2" \
    -- reach "$fdb" "fdb -> web:6379 on spare" 10.79.0.1 tcp 10.79.0.2 6379
mutant "server's link to arson-2" "$st network_links::ip saddr 10.77.0.2 ip daddr 10.77.0.17 tcp dport 4500 accept" \
    -- reach "$server" "server -> fdb-3.arson-2:4500/tcp" 10.77.0.2 tcp 10.77.0.17 4500
mutant "the MSS clamp" "$st mesh_mss::maxseg" \
    -- through_mesh "MSS clamped" "^out 10\.77\.0\.2 > 10\.77\.0\.17 tcp 4500 S mss 1260$" \
    reach "$server" "server -> fdb-3.arson-2:4500/tcp" 10.77.0.2 tcp 10.77.0.17 4500
mutant "network_links' closing drop: links are checked on this host too" "$st network_links::drop" \
    -- blocked "$fdb" "fdb -> server:9000/tcp (served, not linked)" tcp 10.77.0.2 9000
mutant "the IPv6 input drop for the mesh" "ip6 arsonist_stacks input::iifname \"arsmesh0\" drop" \
    -- blocked "$remote" "arson-2 -> host [fd0e::1]:7000" tcp fd0e::1 7000
mutant "the IPv6 forward drop from the mesh" "ip6 arsonist_stacks forward::iifname \"arsmesh0\" drop" \
    -- dropped "$remote" "arson-2 -> internet [fd0f::2]:7777/udp" inet "udp6 7777 from fd0e::2" \
    udp fd0f::2 7777

echo "== every layer of a check, and each layer alone"
layers "a member's spoofed source into another's flow" \
    "$st sources::fib saddr . iif oif missing drop" \
    "$st sources::iifname . ip saddr != {" \
    "$st forward::fib saddr . iif oif missing drop" \
    -- injected
layers "arson-2 sending as this host's member" \
    "$st forward::fib saddr oifname != {" \
    "$st forward::iifname $mesh ip saddr {" \
    -- spoofing "$remote" 10.77.0.2 \
    dropped "$remote" "arson-2 as server -> fdb:4500/udp" fdb "udp 4500 from 10.77.0.2" \
    udp 10.77.0.1 4500 --source 10.77.0.2
layers "the mesh to the internet" \
    "$st forward::iifname $mesh oifname != \"arsvc*\" drop" \
    "$st forward::iifname $mesh ip daddr != {" \
    "$st forward::ip saddr $all oifname != \"arsvc*\"" \
    "$st forward::ip saddr 10.77.0.0/24 ip daddr != 10.77.0.0/24 drop" \
    "$st forward::ip saddr $all drop" \
    "$st forward::iifname $mesh drop" \
    -- dropped "$remote" "fdb-3.arson-2 -> internet:7777/udp" inet "udp 7777 from 10.77.0.17" \
    udp 12.0.0.1 7777
layers "a member's network address to the internet" \
    "$st forward::ip saddr $all oifname != \"arsvc*\"" \
    "$st forward::ip saddr 10.77.0.0/24 ip daddr != 10.77.0.0/24 drop" \
    "$st network_links::drop" \
    "$st forward::ip saddr $all drop" \
    -- dropped "$server" "server (egress) as 10.77.0.2 -> internet:7777/udp" inet "udp 7777 from 10.77.0.2" \
    udp 12.0.0.1 7777 --source 10.77.0.2
layers "a member's address on another network" \
    "$st forward::ip saddr 10.77.0.0/24 ip daddr != 10.77.0.0/24 drop" \
    "$st forward::ip daddr 10.79.0.0/24 ip saddr != 10.79.0.0/24 drop" \
    "$st network_links::drop" \
    "$st network_serve::drop" \
    "$st forward::ip saddr $all drop" \
    "$st forward::ip daddr $all drop" \
    "$st forward::iifname \"arsvc*\" ip daddr { 10.0.0.0-11.0.0.255" \
    "$st forward::iifname \"arsvc*\" drop" \
    "$st forward::oifname \"arsvc*\" drop" \
    -- dropped "$fdb" "fdb as 10.77.0.1 -> web:6379/udp on spare" web "udp 6379 from 10.77.0.1" \
    udp 10.79.0.2 6379 --source 10.77.0.1
layers "a slot to a member" \
    "$slots forward::iifname \"arsonist*\" ip daddr $all drop" \
    "$slots forward::iifname \"arsonist*\" oifname != \"vmbr0\" drop" \
    "$slots forward::iifname \"arsonist*\" meta mark" \
    "$st forward::ip daddr $all iifname != \"arsvc*\"" \
    "$st forward::ip daddr 10.77.0.0/24 ip saddr != 10.77.0.0/24 drop" \
    "$st network_serve::drop" \
    "$st forward::ip daddr $all drop" \
    "$st forward::oifname \"arsvc*\" drop" \
    -- dropped "$slot" "slot -> fdb:4500/udp" fdb "udp 4500 from 172.30.0.2" udp 10.77.0.1 4500
layers "a slot to the mesh" \
    "$slots forward::iifname \"arsonist*\" oifname $mesh drop" \
    "$slots forward::iifname \"arsonist*\" ip daddr $all drop" \
    "$slots forward::iifname \"arsonist*\" oifname != \"vmbr0\" drop" \
    "$slots forward::iifname \"arsonist*\" meta mark" \
    "$st forward::oifname $mesh iifname != \"arsvc*\" drop" \
    "$st forward::oifname $mesh ip saddr != {" \
    "$st forward::ip daddr $all iifname != \"arsvc*\"" \
    "$st forward::ip daddr 10.77.0.0/24 ip saddr != 10.77.0.0/24 drop" \
    "$st forward::ip daddr $all drop" \
    "$st forward::oifname $mesh drop" \
    -- not_through_mesh "a slot" "^out 172\.30\.0\.2 " \
    blocked "$slot" "slot -> fdb-3.arson-2:4500/udp" udp 10.77.0.17 4500
layers "the mesh to the host" \
    "$st input::iifname $mesh drop" \
    "$st input::ip saddr $all drop" \
    -- blocked "$remote" "fdb-3.arson-2 -> host:7000" tcp 11.0.0.1 7000
layers "a member's network address to the host" \
    "$st input::ip saddr $all drop" \
    "$st input::iifname \"arsvc*\" drop" \
    -- blocked "$fdb" "fdb as 10.77.0.1 -> its tap's host address:7000" tcp 172.31.0.1 7000 --source 10.77.0.1

echo "$passed passed, $failed failed; $killed mutants failed their check or layers held, $alive did not, $hollow named no rule"
echo "the loaded ruleset was:"
cat "$work/ruleset.nft"
[ "$failed" = 0 ] && [ "$alive" = 0 ] && [ "$hollow" = 0 ]
