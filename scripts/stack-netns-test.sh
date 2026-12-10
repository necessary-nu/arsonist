#!/usr/bin/env bash
# Loads the slot table and the stack table with real `arsonist network up`
# and `arsonist stack network up` in an unprivileged user and network
# namespace, wires veth pairs named like a host's taps to namespaces that
# stand in for the internet, a slot and stack units, and sends real
# traffic to check what the two tables let through. Needs no root: run it
# as an ordinary user with unshare, nft, iproute2 and python3 installed.
#
# It runs as init of a PID namespace of its own, so that however it ends,
# even killed outright, the kernel kills every process it started: the
# listeners and the processes holding the namespaces open.
#
#   scripts/stack-netns-test.sh [path/to/arsonist]
#
# Topology, all addresses made up:
#
#   internet ns  eth0 11.0.0.2/24 (the gateway, and the uplink's LAN),
#                12.0.0.1 public, 10.9.9.9 private, 169.254.9.9 link-local,
#                192.0.0.9 special; routes to the client
#   client ns    eth0 12.0.2.2/24, a client on the internet beyond it
#   host ns      vmbr0 11.0.0.1/24, default via 11.0.0.2
#                arsonist0 172.30.0.1/30  -> slot  172.30.0.2
#                arsvc0    172.31.0.1/30  -> db    172.31.0.2  none
#                arsvc1    172.31.0.5/30  -> api   172.31.0.6  egress
#                arsvc2    172.31.0.9/30  -> web   172.31.0.10 none
#                (arsvc3   ghost, registered, no tap)
#                arsvc4    172.31.0.17/30 -> rogue 172.31.0.18 unregistered
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
bin=$(realpath "${1:-$here/../target/debug/arsonist}")
probe="$here/netns-probe.py"
export PATH="/usr/sbin:/sbin:$PATH"

if [ "${STACK_NETNS_INNER:-}" != 1 ]; then
    # --kill-child stops the script if unshare itself is killed.
    exec env STACK_NETNS_INNER=1 unshare --user --map-root-user --net --pid --mount-proc \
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

newns inet
newns client
newns slot
newns db
newns api
newns web
newns rogue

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
for a in 12.0.0.1 10.9.9.9 169.254.9.9 192.0.0.9 172.31.0.14; do
    in_ns "$inet" ip addr add "$a/32" dev lo
done
in_ns "$inet" ip route add 172.31.0.0/24 via 11.0.0.1
in_ns "$inet" ip -6 route add fd00::/14 via fd0f::1
in_ns "$inet" ip link add eth1 type veth peer name eth0 netns "$client"
in_ns "$inet" ip addr add 12.0.2.1/24 dev eth1
in_ns "$inet" ip link set eth1 up
in_ns "$inet" sh -c 'echo 1 >/proc/sys/net/ipv4/ip_forward'
in_ns "$client" ip link set lo up
in_ns "$client" ip addr add 12.0.2.2/24 dev eth0
in_ns "$client" ip link set eth0 up
in_ns "$client" ip route add default via 12.0.2.1

veth arsonist0 "$slot" 172.30.0.1/30 172.30.0.2/30 172.30.0.1
veth arsvc0 "$db" 172.31.0.1/30 172.31.0.2/30 172.31.0.1
veth arsvc1 "$api" 172.31.0.5/30 172.31.0.6/30 172.31.0.5
veth arsvc2 "$web" 172.31.0.9/30 172.31.0.10/30 172.31.0.9
veth arsvc4 "$rogue" 172.31.0.17/30 172.31.0.18/30 172.31.0.17

# Arsonist disables IPv6 on the host side of its taps; these keep it, to
# show that the stack's ip6 table drops IPv6 on its own.
ip -6 addr add fd00::1/64 dev arsvc0 nodad
in_ns "$db" ip -6 addr add fd00::2/64 dev eth0 nodad
ip -6 addr add fd01::1/64 dev arsvc1 nodad
in_ns "$api" ip -6 addr add fd01::2/64 dev eth0 nodad
in_ns "$api" ip -6 route add default via fd01::1
in_ns "$db" ip -6 route add default via fd00::1
echo 1 >/proc/sys/net/ipv6/conf/all/forwarding

digest=sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
mkdir -p "$work/state/stacks/t"
cat >"$work/config.toml" <<EOF
state_dir = "$work/state"
[network]
subnet = "172.30.0.0/16"
[stacks]
kernel = "example.org/kernel@$digest"
subnet = "172.31.0.0/24"
EOF
register() {
    cat >"$work/state/stacks/t/stack.json" <<EOF
{
  "name": "t",
  "services": {
    "db": { "image": "example.org/db@$digest" },
    "api": {
      "image": "example.org/api@$digest",
      "network": "egress",
      "publish": [$1],
      "links": { "db": ["4500/tcp"] }
    },
    "web": {
      "image": "example.org/web@$digest",
      "publish": ["8080/tcp"],
      "links": { "api": { "ports": ["443/tcp"], "names": ["api.example.org"] } }
    },
    "ghost": { "image": "example.org/ghost@$digest", "publish": ["9090/udp"] }
  }
}
EOF
}
register '"80/tcp", "8443:443/tcp", "4433/udp"'
echo '{"stacks":{"t":{"db":0,"api":1,"web":2,"ghost":3}}}' >"$work/state/stacks/addresses.json"

arsonist() { "$bin" --config "$work/config.toml" "$@"; }
arsonist network up
slot_table_before=$(nft list table ip arsonist)
arsonist stack network up
nft list ruleset >"$work/ruleset.nft"

host=$$
serve() {
    local pid=$1 name=$2
    shift 2
    in_ns "$pid" python3 -I "$probe" serve "$name" "$@" >"$work/$name.log" 2>&1 &
}
# A UDP listener answers from the address the datagram came to only when
# bound to it.
serve "$inet" inet tcp:7777 udp:12.0.0.1:7777 udp:172.31.0.14:9090
serve "$host" host tcp:7000 tcp6:7000
serve "$slot" slot tcp:22
serve "$db" db tcp:4500 tcp:4501 udp:4500 tcp6:4500
serve "$api" api tcp:80 tcp:443 udp:4433 tcp6:80
serve "$web" web tcp:8080
for name in inet host slot db api web; do
    for _ in $(seq 50); do
        grep -q listening "$work/$name.log" 2>/dev/null && break
        sleep 0.1
    done
done

passed=0
failed=0
result() {
    if [ "$1" = ok ]; then
        passed=$((passed + 1))
        printf 'PASS  %s\n' "$2"
    else
        failed=$((failed + 1))
        printf 'FAIL  %s: got %s\n' "$2" "$3"
    fi
}
# reach FROM_PID DESCRIPTION EXPECTED_PEER PROTO HOST PORT [probe options]
reach() {
    local pid=$1 what=$2 peer=$3
    shift 3
    local out
    out=$(in_ns "$pid" python3 -I "$probe" connect "$@")
    case "$out" in
    *" saw $peer") result ok "$what (seen from $peer)" ;;
    *) result fail "$what" "$out" ;;
    esac
}
# blocked FROM_PID DESCRIPTION PROTO HOST PORT [probe options]
blocked() {
    local pid=$1 what=$2
    shift 2
    local out
    out=$(in_ns "$pid" python3 -I "$probe" connect "$@")
    if [ "$out" = BLOCKED ]; then result ok "$what: dropped"; else result fail "$what" "$out"; fi
}
# answers FROM_PID DESCRIPTION OUTPUT PROTO HOST PORT [probe options]
answers() {
    local pid=$1 what=$2 expected=$3
    shift 3
    local out
    out=$(in_ns "$pid" python3 -I "$probe" connect "$@")
    if [ "$out" = "$expected" ]; then result ok "$what: $out"; else result fail "$what" "$out"; fi
}
# dropped FROM_PID DESCRIPTION LOG LINE PROTO HOST PORT [probe options]:
# no answer, and the listener's LOG gains no LINE, so that a datagram
# delivered with its answer dropped still fails.
dropped() {
    local pid=$1 what=$2 log="$work/$3.log" line=$4
    shift 4
    local before after out
    before=$(grep -c -- "$line\$" "$log" || true)
    out=$(in_ns "$pid" python3 -I "$probe" connect "$@")
    sleep 0.2
    after=$(grep -c -- "$line\$" "$log" || true)
    if [ "$out" = BLOCKED ] && [ "$before" = "$after" ]; then
        result ok "$what: dropped"
    else
        result fail "$what" "$out, and $3 logged $((after - before)) x '$line'"
    fi
}

echo "== published ports"
reach "$client" "internet -> host:80/tcp -> api:80" 12.0.2.2 tcp 11.0.0.1 80
reach "$client" "internet -> host:4433/udp -> api:4433" 12.0.2.2 udp 11.0.0.1 4433
reach "$client" "internet -> host:8443/tcp -> api:443" 12.0.2.2 tcp 11.0.0.1 8443
reach "$slot" "slot -> host:80/tcp -> api (hairpin)" 172.30.0.2 tcp 11.0.0.1 80
reach "$slot" "slot -> host:4433/udp -> api (hairpin)" 172.30.0.2 udp 11.0.0.1 4433
reach "$slot" "slot -> its own tap's host address:80 -> api" 172.30.0.2 tcp 172.30.0.1 80
reach "$slot" "slot -> host:8080 -> web (none mode, published)" 172.30.0.2 tcp 11.0.0.1 8080
reach "$api" "api (egress) -> host:8080 -> web" 172.31.0.6 tcp 11.0.0.1 8080
dropped "$client" "internet -> host:9090/udp -> ghost, whose tap is down, not routed out of the uplink" \
    inet "udp 9090 from 12.0.2.2" udp 11.0.0.1 9090

echo "== links"
reach "$api" "api -> db:4500/tcp (linked)" 172.31.0.6 tcp 172.31.0.2 4500
blocked "$api" "api -> db:4501/tcp (not a linked port)" tcp 172.31.0.2 4501
dropped "$api" "api -> db:4500/udp (linked port, other protocol)" db "udp 4500 from 172.31.0.6" \
    udp 172.31.0.2 4500
reach "$web" "web -> api:443/tcp (linked)" 172.31.0.10 tcp 172.31.0.6 443
blocked "$web" "web -> api:80/tcp (not a linked port)" tcp 172.31.0.6 80
blocked "$db" "db -> api:443 (no link)" tcp 172.31.0.6 443
blocked "$db" "db -> web:8080 (no link)" tcp 172.31.0.10 8080
blocked "$api" "api -> web's guest address:8080 (published, but no link)" tcp 172.31.0.10 8080

echo "== slots and units"
reach "$host" "control: host -> slot:22" 172.30.0.1 tcp 172.30.0.2 22
blocked "$api" "api -> slot:22" tcp 172.30.0.2 22
blocked "$slot" "slot -> api's guest address:80" tcp 172.31.0.6 80
blocked "$slot" "slot -> web's guest address:8080" tcp 172.31.0.10 8080
blocked "$client" "internet -> api's guest address:80" tcp 172.31.0.6 80

echo "== the host"
reach "$client" "control: internet -> host:7000" 12.0.2.2 tcp 11.0.0.1 7000
blocked "$api" "api -> its tap's host address:7000" tcp 172.31.0.5 7000
blocked "$api" "api -> host:7000" tcp 11.0.0.1 7000
blocked "$db" "db -> its tap's host address:7000" tcp 172.31.0.1 7000
blocked "$web" "web -> slot tap's host address:7000" tcp 172.30.0.1 7000

echo "== modes"
reach "$api" "api (egress) -> internet:7777/tcp, masqueraded" 11.0.0.1 tcp 12.0.0.1 7777
reach "$api" "api (egress) -> internet:7777/udp, masqueraded" 11.0.0.1 udp 12.0.0.1 7777
blocked "$db" "db (none) -> internet:7777" tcp 12.0.0.1 7777
blocked "$db" "db (none) -> host:80, published" tcp 11.0.0.1 80
blocked "$web" "web (none) -> host:80, published" tcp 11.0.0.1 80
for dest in 10.9.9.9 169.254.9.9 192.0.0.9 11.0.0.2; do
    reach "$host" "control: host -> $dest:7777" 11.0.0.1 tcp "$dest" 7777
    blocked "$api" "api (egress) -> $dest:7777" tcp "$dest" 7777
done

echo "== spoofed sources"
# spoof on|off PID ADDRESS...: addresses to send from, present only while
# needed, since they shadow the real ones.
spoof() {
    local op=$1 pid=$2
    shift 2
    for a in "$@"; do in_ns "$pid" ip addr "$op" "$a/32" dev lo; done
}
spoof add "$api" 12.0.0.99 172.31.0.2 172.31.0.7 172.31.0.5
spoof add "$web" 172.31.0.6
for source in 12.0.0.99 172.31.0.2 172.31.0.7 172.31.0.5; do
    dropped "$api" "api (egress) as $source -> internet:7777/udp" inet "udp 7777 from $source" \
        udp 12.0.0.1 7777 --source "$source"
done
blocked "$web" "web as api (172.31.0.6) -> db:4500, api's link" tcp 172.31.0.2 4500 --source 172.31.0.6
spoof del "$api" 12.0.0.99 172.31.0.2 172.31.0.7 172.31.0.5
spoof del "$web" 172.31.0.6
spoof add "$inet" 172.31.0.2 172.30.0.2
dropped "$inet" "internet as db (172.31.0.2) -> host:4433/udp, reflecting off api" \
    api "udp 4433 from 172.31.0.2" udp 11.0.0.1 4433 --source 172.31.0.2
dropped "$inet" "internet as the slot (172.30.0.2) -> host:4433/udp, reflecting off api" \
    api "udp 4433 from 172.30.0.2" udp 11.0.0.1 4433 --source 172.30.0.2
spoof del "$inet" 172.31.0.2 172.30.0.2
dropped "$rogue" "unregistered tap arsvc4 -> internet:7777/udp" inet "udp 7777 from 172.31.0.18" \
    udp 12.0.0.1 7777
blocked "$rogue" "unregistered tap arsvc4 -> host:80, published" tcp 11.0.0.1 80

echo "== IPv6"
reach "$inet" "control: internet -> [fd0f::1]:7000" fd0f::2 tcp fd0f::1 7000
blocked "$db" "db -> host [fd00::1]:7000" tcp fd00::1 7000
blocked "$api" "api -> db [fd00::2]:4500" tcp fd00::2 4500
blocked "$inet" "internet -> api [fd01::2]:80" tcp fd01::2 80
db_ll=$(ip -6 -o addr show dev arsvc0 scope link | awk '{print $4}' | cut -d/ -f1)
blocked "$db" "db -> host link-local [$db_ll]:7000" tcp "$db_ll%eth0" 7000

echo "== replacing the table keeps established connections"
in_ns "$client" python3 -I "$probe" connect tcp 11.0.0.1 80 --hold 3 >"$work/held.out" &
held=$!
sleep 1
register '"8443:443/tcp", "4433/udp"'
arsonist stack network up
answers "$client" "internet -> host:80 once api no longer publishes it reaches the host" REFUSED \
    tcp 11.0.0.1 80
wait "$held"
case "$(cat "$work/held.out")" in
"api saw 12.0.2.2 / api saw 12.0.2.2") result ok "connection to host:80 opened before the replacement still works" ;;
*) result fail "connection held across the replacement" "$(cat "$work/held.out")" ;;
esac
register '"80/tcp", "8443:443/tcp", "4433/udp"'
arsonist stack network up
reach "$client" "internet -> host:80 once published again" 12.0.2.2 tcp 11.0.0.1 80

echo "== stack network down"
if arsonist stack network down 2>"$work/down.err"; then
    result fail "stack network down with unit taps up" "it removed the table"
else
    result ok "stack network down refused while unit taps exist: $(tail -1 "$work/down.err")"
fi
for tap in arsvc0 arsvc1 arsvc2 arsvc4; do ip link del "$tap"; done
arsonist stack network down
if nft list tables | grep -q arsonist_stacks; then
    result fail "stack network down without taps" "$(nft list tables)"
else
    result ok "stack network down removed both stack tables"
fi
if [ "$(nft list table ip arsonist)" = "$slot_table_before" ]; then
    result ok "the slot table is as network up left it"
else
    result fail "slot table untouched" "it changed"
fi

echo "$passed passed, $failed failed; the loaded ruleset was:"
cat "$work/ruleset.nft"
[ "$failed" = 0 ]
