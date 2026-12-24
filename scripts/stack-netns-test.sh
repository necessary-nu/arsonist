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
#                arsvc5    172.31.0.21/30 -> the publish proxy 172.31.0.22,
#                          in a namespace of its own, as `stack publish
#                          wire` joins it
#                ts0       100.64.0.1/32, standing in for tailscale0: the
#                          tailnet 100.64.0.0/10 routed by table 52, as
#                          Tailscale routes it
#   tailnet ns   eth0 100.88.89.55 (in t's reach) and 100.88.89.56 (not)
#
# web and api also serve TLS on 9443, published by server name: web as
# 443/tls (web.example.com, and the default for 443), api as 443/tls and
# 10443/tls (api.example.com and *.api.example.com). The real publish
# proxy runs for them, and real TLS clients check what reaches whom.
#
# The proxy runs as arsonist-publish.service confines it: with
# CAP_NET_RAW and CAP_NET_BIND_SERVICE alone, ambient, and no new
# privileges (setpriv, from util-linux), from a copy of the binary that an
# upgrade replaces. It is reloaded with SIGUSR2, as ExecReload signals it,
# while connections sit open, pass data and arrive, and it is wired again
# with the kernel's reverse-path filter strict.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
bin=$(realpath "${1:-$here/../target/debug/arsonist}")
probe="$here/netns-probe.py"
tls_probe="$here/tls-publish-probe.py"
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
newns tailnet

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

ip link add ts0 type veth peer name eth0 netns "$tailnet"
ip addr add 100.64.0.1/32 dev ts0
ip link set ts0 up
ip rule add pref 5270 lookup 52
ip route add 100.64.0.0/10 dev ts0 table 52
in_ns "$tailnet" ip link set lo up
in_ns "$tailnet" ip addr add 100.88.89.55/32 dev eth0
in_ns "$tailnet" ip addr add 100.88.89.56/32 dev eth0
in_ns "$tailnet" ip link set eth0 up
in_ns "$tailnet" ip route add 100.64.0.1 dev eth0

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
[stacks.grants.t]
publish = ["80/tcp", "8443/tcp", "4433/udp", "8080/tcp", "9090/udp", "443/tls", "10443/tls"]
server_names = { web = ["web.example.com"], api = ["api.example.com", "*.api.example.com"] }
tls_default = { 443 = "web" }
egress = true
reach = ["100.88.89.55", "100.64.0.0/16"]
vcpus = 8
memory = "8G"
EOF
# register API_PUBLISH [none]: stack t with api's publish entries, and
# web's tls publish unless the second argument is "none".
register() {
    local web_tls=', "443:9443/tls"'
    [ "${2:-}" != none ] || web_tls=
    cat >"$work/state/stacks/t/stack.json" <<EOF
{
  "name": "t",
  "services": {
    "db": { "image": "example.org/db@$digest" },
    "api": {
      "image": "example.org/api@$digest",
      "network": "egress",
      "publish": [$1, "443:9443/tls", "10443:9443/tls"],
      "links": { "db": ["4500/tcp"] }
    },
    "web": {
      "image": "example.org/web@$digest",
      "publish": ["8080/tcp"$web_tls],
      "links": { "api": { "ports": ["443/tcp"], "names": ["api.example.org"] } }
    },
    "ghost": { "image": "example.org/ghost@$digest", "publish": ["9090/udp"] }
  }
}
EOF
}
register '"80/tcp", "8443:443/tcp", "4433/udp"'
echo '{"stacks":{"t":{"db":0,"api":1,"web":2,"ghost":3}},"publish":5}' >"$work/state/stacks/addresses.json"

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
serve "$tailnet" tailnet tcp:7777 udp:100.88.89.55:7777

# A CA, and a certificate from it for each of web and api.
pki=$work/pki
mkdir -p "$pki"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
    -subj "/CN=netns test CA" -keyout "$pki/ca.key" -out "$pki/ca.pem" 2>/dev/null
for leaf in "web web.example.com DNS:web.example.com" \
    "api api.example.com DNS:api.example.com,DNS:*.api.example.com"; do
    # shellcheck disable=SC2086
    set -- $leaf
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=$2" \
        -keyout "$pki/$1.key" -out "$pki/$1.csr" 2>/dev/null
    openssl x509 -req -in "$pki/$1.csr" -CA "$pki/ca.pem" -CAkey "$pki/ca.key" -CAcreateserial \
        -days 1 -out "$pki/$1.pem" -extfile <(echo "subjectAltName=$3") 2>/dev/null
done
tls_serve() {
    in_ns "$1" python3 -I "$tls_probe" serve "$2" 9443 "$pki/$2.pem" "$pki/$2.key" >"$work/$2-tls.log" 2>&1 &
}
tls_serve "$api" api
tls_serve "$web" web
# running PID: whether PID runs, a zombie not counting.
running() {
    local s
    s=$(sed 's/.*) //' "/proc/$1/stat" 2>/dev/null | cut -d' ' -f1) && [ -n "$s" ] && [ "$s" != Z ]
}
# The publish proxy, in a network namespace of its own, joined to this
# one as arsonist-publish.service's ExecStartPost joins it: `stack publish
# wire` starts in the proxy's namespace, as systemd starts it, and moves to
# PID 1's, which is this script's. As root of this user namespace the
# proxy would hold every capability, so the securebits make root count for
# nothing, as the service's dynamic user does not.
mkdir -p "$work/bin"
proxy_bin=$work/bin/arsonist
cp "$bin" "$proxy_bin"
: >"$work/proxy.log"
start_proxy() {
    local from
    from=$(wc -l <"$work/proxy.log")
    unshare --net -- setpriv \
        --securebits=+noroot,+noroot_locked,+no_setuid_fixup,+no_setuid_fixup_locked,+keep_caps_locked \
        --bounding-set=-all,+net_raw,+net_bind_service --inh-caps=-all,+net_raw,+net_bind_service \
        --ambient-caps=-all,+net_raw,+net_bind_service --no-new-privs -- \
        "$proxy_bin" stack publish run --routes "$work/state/stacks/publish" >>"$work/proxy.log" 2>&1 &
    proxy=$!
    while [ "$(readlink "/proc/$proxy/ns/net")" = "$(readlink /proc/self/ns/net)" ]; do sleep 0.01; done
    nsenter --net="/proc/$proxy/ns/net" -- "$bin" --config "$work/config.toml" \
        stack publish wire "$proxy" 2>&1 | tee "$work/wire.log"
    for _ in $(seq 50); do
        tail -n +$((from + 1)) "$work/proxy.log" | grep -q "listening on port 10443" && break
        sleep 0.1
    done
}
# stop_proxy: SIGTERM to the proxy, until it and its namespace are gone.
stop_proxy() {
    kill "$proxy"
    for _ in $(seq 50); do running "$proxy" || break; sleep 0.1; done
    for _ in $(seq 50); do ip link show arsvc5 >/dev/null 2>&1 || break; sleep 0.1; done
}
start_proxy
for name in inet host slot db api web tailnet api-tls web-tls; do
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

echo "== reach"
reach "$api" "api (egress) -> tailnet 100.88.89.55:7777/tcp, in reach, out of ts0, masqueraded" \
    100.64.0.1 tcp 100.88.89.55 7777
reach "$api" "api (egress) -> tailnet 100.88.89.55:7777/udp, in reach, out of ts0, masqueraded" \
    100.64.0.1 udp 100.88.89.55 7777
reach "$host" "control: host -> tailnet 100.88.89.56:7777" 100.64.0.1 tcp 100.88.89.56 7777
blocked "$api" "api (egress) -> tailnet 100.88.89.56:7777, not in reach" tcp 100.88.89.56 7777
blocked "$db" "db (none) -> tailnet 100.88.89.55:7777, reach is for egress units" tcp 100.88.89.55 7777
blocked "$web" "web (none) -> tailnet 100.88.89.55:7777, reach is for egress units" tcp 100.88.89.55 7777
blocked "$api" "api (egress) -> the host's own tailnet address 100.64.0.1:7000, in reach" \
    tcp 100.64.0.1 7000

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

# tls FROM_PID DESCRIPTION REGEX HOST PORT [tls-publish-probe connect options]
tls() {
    local pid=$1 what=$2 want=$3
    shift 3
    local out
    out=$(in_ns "$pid" python3 -I "$tls_probe" connect "$@" 2>&1)
    if [[ "$out" =~ $want ]]; then result ok "$what: $out"; else result fail "$what" "$out"; fi
}
ca=(--ca "$pki/ca.pem")
echo "== publish by server name"
if grep -q "publish: the proxy (pid $proxy) is at 172.31.0.22 behind arsvc5" "$work/wire.log"; then
    result ok "stack publish wire, started in the proxy's namespace, wires it from the host's"
else
    result fail "wire from the proxy's namespace" "$(cat "$work/wire.log")"
fi
if out=$(nsenter --net="/proc/$proxy/ns/net" -- env ARSONIST_HOST_NETNS="/proc/$proxy/ns/net" \
    "$bin" --config "$work/config.toml" stack publish wire "$proxy" 2>&1); then
    result fail "wire with the proxy's namespace as the host's" "$out"
elif [[ "$out" == *"is the publish proxy's own network namespace, not the host's"* ]]; then
    result ok "stack publish wire refuses the proxy's own namespace as the host's"
else
    result fail "the refusal of the proxy's namespace" "$out"
fi
tls "$client" "internet -> host:443 web.example.com -> web, client address and port kept" \
    '^web saw 12\.0\.2\.2:40001 sni=web\.example\.com alpn=- cn=web\.example\.com$' \
    11.0.0.1 443 --sni web.example.com "${ca[@]}" --sport 40001
tls "$client" "internet -> host:443 acme-tls/1 to api.example.com -> api" \
    '^api saw 12\.0\.2\.2:[0-9]+ sni=api\.example\.com alpn=acme-tls/1 cn=api\.example\.com$' \
    11.0.0.1 443 --sni api.example.com "${ca[@]}" --alpn acme-tls/1
tls "$client" "API.Example.COM, in mixed case -> api" '^api saw .* sni=API\.Example\.COM .*cn=api\.example\.com$' \
    11.0.0.1 443 --sni API.Example.COM "${ca[@]}"
tls "$client" "x.api.example.com -> api, by its wildcard" '^api saw .* sni=x\.api\.example\.com .*cn=api\.example\.com$' \
    11.0.0.1 443 --sni x.api.example.com "${ca[@]}"
tls "$client" "no server name on 443 -> web, its default" '^web saw 12\.0\.2\.2:[0-9]+ sni=- ' 11.0.0.1 443 --ca none
tls "$client" "an unknown name on 443 -> web, its default" '^web saw .* sni=other\.example\.net ' \
    11.0.0.1 443 --sni other.example.net --ca none
tls "$client" "internet -> host:10443 api.example.com -> api" '^api saw 12\.0\.2\.2:.*cn=api\.example\.com$' \
    11.0.0.1 10443 --sni api.example.com "${ca[@]}"
tls "$client" "10443 has no default: web.example.com is closed" '^CLOSED$' 11.0.0.1 10443 --sni web.example.com --ca none
tls "$client" "10443 has no default: no server name is closed" '^CLOSED$' 11.0.0.1 10443 --ca none
out=$(in_ns "$client" python3 -I "$tls_probe" raw 11.0.0.1 443 474554202f20485454502f312e310d0a0d0a)
if [ "$out" = CLOSED ]; then result ok "HTTP on 443 is closed"; else result fail "HTTP on 443" "$out"; fi
tls "$slot" "slot -> host:443 api.example.com -> api (hairpin)" '^api saw 172\.30\.0\.2:[0-9]+ .*cn=api\.example\.com$' \
    11.0.0.1 443 --sni api.example.com "${ca[@]}"
tls "$slot" "slot -> its tap's host address:443 -> web" '^web saw 172\.30\.0\.2:' \
    172.30.0.1 443 --sni web.example.com "${ca[@]}"
tls "$api" "api (egress) -> host:443 web.example.com -> web" '^web saw 172\.31\.0\.6:[0-9]+ .*cn=web\.example\.com$' \
    11.0.0.1 443 --sni web.example.com "${ca[@]}"
tls "$db" "db (none) -> host:443: dropped" '^TIMEOUT$' 11.0.0.1 443 --sni web.example.com --ca none --timeout 1.5
tls "$web" "web (none) -> host:443: dropped" '^TIMEOUT$' 11.0.0.1 443 --sni api.example.com --ca none --timeout 1.5
tls "$client" "internet -> the proxy's own address:443: dropped" '^TIMEOUT$' 172.31.0.22 443 --ca none --timeout 1.5
tls "$slot" "slot -> the proxy's own address:443: dropped" '^TIMEOUT$' 172.31.0.22 443 --ca none --timeout 1.5
tls "$client" "internet -> web's guest TLS port: dropped" '^TIMEOUT$' 172.31.0.10 9443 --ca none --timeout 1.5
blocked "$proxy" "the proxy -> db:4500, not a tls port" tcp 172.31.0.2 4500
blocked "$proxy" "the proxy -> internet:7777" tcp 12.0.0.1 7777
blocked "$proxy" "the proxy -> its veth's host address:7000" tcp 172.31.0.21 7000
blocked "$proxy" "the proxy -> web:8080, published, but not as tls" tcp 172.31.0.10 8080

echo "== changing the routes keeps connections already passed on"
in_ns "$client" python3 -I "$tls_probe" connect 11.0.0.1 443 --sni api.example.com "${ca[@]}" --hold 4 \
    >"$work/tls-held.out" &
held=$!
sleep 1
register '"80/tcp", "8443:443/tcp", "4433/udp"' none
arsonist stack network up
sleep 2
tls "$client" "once web no longer publishes 443/tls, 443 has no default: web.example.com is closed" '^CLOSED$' \
    11.0.0.1 443 --sni web.example.com --ca none
wait "$held"
held_out=$(cat "$work/tls-held.out")
if [[ "$held_out" =~ ^api\ saw\ .*\ /\ api\ echo\ after\ the\ hold$ ]]; then
    result ok "a connection to api held across the change still works: $held_out"
else
    result fail "connection held across the routes change" "$held_out"
fi
register '"80/tcp", "8443:443/tcp", "4433/udp"'
arsonist stack network up
sleep 2
tls "$client" "web.example.com reaches web again once it publishes 443/tls again" '^web saw ' \
    11.0.0.1 443 --sni web.example.com "${ca[@]}"

# reload_proxy: SIGUSR2 to the proxy, as ExecReload sends it; sets new to
# the process the old one says it handed over to.
reload_proxy() {
    local from
    from=$(wc -l <"$work/proxy.log")
    new=
    kill -USR2 "$proxy"
    for _ in $(seq 100); do
        new=$(tail -n +$((from + 1)) "$work/proxy.log" |
            sed -n 's/.*handed over to process \([0-9]*\);.*/\1/p' | head -1)
        [ -n "$new" ] && return 0
        sleep 0.1
    done
    return 1
}
status_of() {
    awk '/^(Uid|CapPrm|CapEff|CapBnd|CapAmb|NoNewPrivs):/ {printf "%s%s ", $1, $2}' "/proc/$1/status"
}
# reload_with_traffic WHAT: a reload of the proxy while one connection sits
# open and idle, one passes data, and clients connect over and over.
reload_with_traffic() {
    local what=$1 old=$proxy held chat looping out
    local old_status old_ns
    old_status=$(status_of "$old")
    old_ns=$(readlink "/proc/$old/ns/net")
    rm -f "$work/release" "$work/loop-done"
    in_ns "$client" python3 -I "$tls_probe" connect 11.0.0.1 443 --sni api.example.com "${ca[@]}" \
        --hold-until "$work/release" >"$work/held.out" 2>&1 &
    held=$!
    in_ns "$client" python3 -I "$tls_probe" connect 11.0.0.1 10443 --sni x.api.example.com "${ca[@]}" \
        --chat-until "$work/release" >"$work/chat.out" 2>&1 &
    chat=$!
    in_ns "$client" python3 -I "$tls_probe" loop 11.0.0.1 443 --sni web.example.com "${ca[@]}" \
        --until "$work/loop-done" >"$work/loop.out" 2>&1 &
    looping=$!
    sleep 1
    if reload_proxy; then
        result ok "$what: process $new took over from $old"
    else
        result fail "$what" "no handover in the proxy's log"
        return
    fi
    sleep 1
    touch "$work/loop-done"
    wait "$looping"
    out=$(cat "$work/loop.out")
    if [[ "$out" =~ ^ok=[1-9][0-9]*\ failed=0$ ]]; then
        result ok "$what: clients connecting across it: $out"
    else
        result fail "$what: clients connecting across it" "$out"
    fi
    if [ "$(status_of "$new")" = "$old_status" ]; then
        result ok "$what: the new process has the old one's user and capabilities: $old_status"
    else
        result fail "$what: the new process's user and capabilities" "$(status_of "$new"), was $old_status"
    fi
    if [ "$(readlink "/proc/$new/ns/net")" = "$old_ns" ]; then
        result ok "$what: the new process runs in the old one's network namespace"
    else
        result fail "$what: the new process's network namespace" "$(readlink "/proc/$new/ns/net")"
    fi
    if running "$old"; then
        result ok "$what: the old process still runs while it carries open connections"
    else
        result fail "$what: the old process" "it exited with connections open"
    fi
    touch "$work/release"
    wait "$held" "$chat"
    out=$(cat "$work/held.out")
    if [[ "$out" =~ ^api\ saw\ .*\ /\ api\ echo\ after\ the\ hold$ ]]; then
        result ok "$what: an idle connection open across it still answers"
    else
        result fail "$what: an idle connection open across it" "$out"
    fi
    out=$(cat "$work/chat.out")
    if [[ "$out" =~ /\ chatted\ [1-9][0-9]*\ lines$ ]]; then
        result ok "$what: a connection passing data across it: ${out##*/ }"
    else
        result fail "$what: a connection passing data across it" "$out"
    fi
    for _ in $(seq 50); do running "$old" || break; sleep 0.1; done
    if running "$old"; then
        result fail "$what: the old process" "still runs with its connections closed"
    else
        result ok "$what: the old process exited once its connections had closed"
    fi
    proxy=$new
}

# [spec:ars:req:stack.network.tls.reload/test]
echo "== reloading the proxy keeps every connection"
reload_with_traffic "a reload"

echo "== an upgraded binary takes over the same way"
cp "$bin" "$work/bin/upgrade"
printf 'another build' >>"$work/bin/upgrade"
mv -f "$work/bin/upgrade" "$proxy_bin"
out=$(readlink "/proc/$proxy/exe")
if [[ "$out" == *" (deleted)" ]]; then
    result ok "once replaced, the running proxy's binary is $out"
else
    result fail "the running proxy's binary once replaced" "$out"
fi
reload_with_traffic "an upgrade"
if cmp -s "/proc/$proxy/exe" "$proxy_bin"; then
    result ok "the new process runs the binary now at $proxy_bin: $(readlink "/proc/$proxy/exe")"
else
    result fail "the new process's binary" "$(readlink "/proc/$proxy/exe")"
fi

# [spec:ars:req:stack.network.tls.reverse-path/test]
echo "== a strict reverse-path filter"
echo 1 >/proc/sys/net/ipv4/conf/default/rp_filter
stop_proxy
start_proxy
out=$(cat /proc/sys/net/ipv4/conf/arsvc5/rp_filter)
if [ "$out" = 0 ]; then
    result ok "the proxy's veth, made strict by default, is set to rp_filter 0"
else
    result fail "the proxy's veth's rp_filter" "$out"
fi
tls "$client" "and the proxy's connections to units pass it" '^web saw 12\.0\.2\.2:' \
    11.0.0.1 443 --sni web.example.com "${ca[@]}"
echo 1 >/proc/sys/net/ipv4/conf/all/rp_filter
stop_proxy
start_proxy
if grep -q "net.ipv4.conf.all.rp_filter is 1, strict," "$work/wire.log"; then
    result ok "stack publish wire warns while all's rp_filter is strict"
else
    result fail "the warning of a strict all" "$(cat "$work/wire.log")"
fi
tls "$client" "with all strict, the kernel drops the proxy's connections, as warned" '^TIMEOUT$' \
    11.0.0.1 443 --sni web.example.com --ca none --timeout 3
for c in all default; do echo 0 >"/proc/sys/net/ipv4/conf/$c/rp_filter"; done
stop_proxy
start_proxy
if grep -q "rp_filter" "$work/wire.log"; then
    result fail "no warning once all is 0 again" "$(cat "$work/wire.log")"
else
    result ok "no warning once all's rp_filter is 0 again"
fi
tls "$client" "and tls publishes reach their units again" '^web saw 12\.0\.2\.2:' \
    11.0.0.1 443 --sni web.example.com "${ca[@]}"

# [spec:ars:req:stack.network.tls.strict-taps/test]
echo "== strict units' taps on a host that sets src_valid_mark"
conf=/proc/sys/net/ipv4/conf
# rp_drops: how many packets the kernel's reverse-path filter has dropped.
rp_drops() {
    python3 -I -c '
lines = [l.split() for l in open("/proc/net/netstat") if l.startswith("TcpExt:")]
print(dict(zip(*lines))["IPReversePathFilter"])'
}
echo 1 >"$conf/all/src_valid_mark"
for tap in arsvc0 arsvc1 arsvc2; do echo 1 >"$conf/$tap/rp_filter"; done
rules=$(ip rule show pref 1442)
before=$(rp_drops)
tls "$client" "a tls publish reaches web" '^web saw 12\.0\.2\.2:' \
    11.0.0.1 443 --sni web.example.com "${ca[@]}"
tls "$client" "and api" '^api saw 12\.0\.2\.2:' \
    11.0.0.1 443 --sni api.example.com "${ca[@]}"
dropped=$(($(rp_drops) - before))
if [ "$dropped" = 0 ]; then
    result ok "and the reverse-path filter dropped none of their packets"
else
    result fail "the reverse-path filter's drops" "$dropped"
fi
ip rule del pref 1442
tls "$client" "without the rule at 1442, the filter drops the units' answers" '^TIMEOUT$' \
    11.0.0.1 443 --sni web.example.com --ca none --timeout 3
stop_proxy
start_proxy
if [ -n "$rules" ] && [ "$(ip rule show pref 1442)" = "$rules" ]; then
    result ok "wired again, the host has the rule once: $rules"
else
    result fail "the rule at 1442 once wired again" "$(ip rule show pref 1442), was $rules"
fi
tls "$client" "and tls publishes reach web again" '^web saw 12\.0\.2\.2:' \
    11.0.0.1 443 --sni web.example.com "${ca[@]}"
if [ "$(cat "$conf"/arsvc{0,1,2}/rp_filter "$conf/all/src_valid_mark" | tr '\n' ' ')" = "1 1 1 1 " ]; then
    result ok "wiring left the taps' rp_filter and the host's src_valid_mark alone"
else
    result fail "the taps' rp_filter and src_valid_mark" "$(cat "$conf"/arsvc{0,1,2}/rp_filter "$conf/all/src_valid_mark")"
fi
echo 0 >"$conf/all/src_valid_mark"
for tap in arsvc0 arsvc1 arsvc2; do echo 0 >"$conf/$tap/rp_filter"; done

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
if arsonist stack network down 2>"$work/down.err"; then
    result fail "stack network down with the proxy's veth up" "it removed the table"
else
    result ok "stack network down refused while the proxy's veth exists: $(tail -1 "$work/down.err")"
fi
stop_proxy
arsonist stack network down
rules=$(ip rule show pref 1442; ip rule show pref 1443)
if [ -z "$rules" ]; then
    result ok "stack network down removed the rules that route answers to the proxy"
else
    result fail "the proxy's rules" "$rules"
fi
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
