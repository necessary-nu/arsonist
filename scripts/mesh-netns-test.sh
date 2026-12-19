#!/usr/bin/env bash
# Runs the real `arsonist mesh run` on three simulated hosts, each in its
# own unprivileged network namespace with the real stack firewall
# (`arsonist stack network up`) and a unit namespace standing in for one
# member VM, and checks what the mesh carries, refuses and answers, what
# each host learns of the others' members, and what `mesh status` and
# `mesh check` report. A rogue peer (examples/mesh_rogue.rs) sends and
# announces what a well-behaved mesh never would. First, `arsonist install`
# writes the mesh's units and sysctl.d file into directories of the
# harness's. Last, two more hosts meet only through an iroh relay they find
# by DNS name, at a resolver of the harness's, refuse it when its
# certificate does not chain to relay_ca or names another host, and ask
# no other resolver when theirs is gone. Then
# scripts/mesh-wireguard-netns-test.sh checks kernel WireGuard on a
# jumbo-frame path of its own. Needs no root: unshare, nsenter, iproute2,
# nft, flock, openssl, systemd-sysctl and Python 3.12 or later, as an
# ordinary user, and for WireGuard the wireguard module already loaded.
#
#   scripts/mesh-netns-test.sh [path/to/arsonist [path/to/mesh_rogue]]
#
# The defaults are target/release/arsonist (build it with --release for
# the measurements) and target/debug/examples/mesh_rogue. MESH_NETNS_LOGS
# prints the meshes' logs at the end even when every check passes.
# MESH_NETNS_RELAY names the relay (target/acc-net/iroh-relay, which
# scripts/networks-acceptance-relay.sh builds); without one, the relay's
# checks are skipped.
#
# With MESH_NETNS_BENCH=path/to/mesh-carriage (bench/mesh-carriage, built
# with --release), it also measures bulk TCP through the offloaded TUN on
# the LAN, in turn with that tool's prototype of the carriage on an
# identical veth pair, and fixed-rate UDP over the lossy WAN, with that
# tool's load generator and link emulator, and compares the MTU the WAN
# keeps under the mesh's QUIC transport with its size-selective black-hole
# detection and with noq's (examples/mesh_mtu_loss.rs, MESH_NETNS_MTU_LOSS,
# built with --release).
# MESH_NETNS_REPS sets the runs of each lossy measurement (5).
#
# Like the other netns harnesses it runs as init of a PID namespace of its
# own, so that however it ends, every process it started dies with it, and
# the namespaces with them.
#
#   h1 arson-1 eth0 192.168.50.1 ==LAN veth, MTU 1500== 192.168.50.2 eth0 h2 arson-2
#      eth1 192.168.51.1 -- r1 ==MTU 1300== r3 -- 192.168.53.3 eth1   h3 arson-3
#      (every host's uplink is 1500 bytes; only the hop between r1 and r3 is narrower)
#   h2 wan0 192.168.54.2 ==emulated WAN: 25 ms each way, 0.5% loss== wan0 192.168.54.3 h3
#   uN: unit of host N on arsvc0, 172.31.0.2, member uN.arson-N of network fdb
#   arson-4: listed by every host, run only by the rogue
#
#   fdb   10.77.0.0/24 direct: arson-1 .0/28, arson-2 .16/28, arson-3 .32/28, arson-4 .48/28
#         names: db for u3.arson-3, which u1 links by that name alone
#   spare 10.79.0.0/24 arson-1 .0/28 (direct), arson-3 .32/28 (any on h3: they disagree)
#   logs  10.78.0.0/24 any: arson-2 .16/28, arson-4 .48/28
#
# h1, h2 and h3 start with the reverse-path filter as Debian 13 sets a
# host up, with udev emulated: see debian_rp_filter.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
bin=$(realpath "${1:-$here/../target/release/arsonist}")
rogue=$(realpath "${2:-$here/../target/debug/examples/mesh_rogue}")
probe="$here/mesh-netns-probe.py"
bench=${MESH_NETNS_BENCH:-}
mtu_loss=${MESH_NETNS_MTU_LOSS:-$here/../target/release/examples/mesh_mtu_loss}
reps=${MESH_NETNS_REPS:-5}
export PATH="/usr/sbin:/sbin:$PATH"

if [ "${MESH_NETNS_INNER:-}" != 1 ]; then
    # --kill-child stops the script if unshare itself is killed.
    exec env MESH_NETNS_INNER=1 unshare --user --map-root-user --net --pid --mount-proc \
        --kill-child=TERM -- "$0" "$bin" "$rogue"
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
# As init, the shell would ignore any signal it does not trap.
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

for c in all default; do echo 0 >"/proc/sys/net/ipv4/conf/$c/rp_filter"; done
# newns VAR: a network namespace with a mount namespace of its own, whose
# /sys shows its own devices, held open by a sleeping process.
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
# pair NS_A DEV_A CIDR_A NS_B DEV_B CIDR_B [MTU]
pair() {
    ip link add tmp-a type veth peer name tmp-b
    ip link set tmp-a netns "/proc/$1/ns/net"
    ip link set tmp-b netns "/proc/$4/ns/net"
    in_ns "$1" ip link set tmp-a name "$2" mtu "${7:-1500}" up
    in_ns "$4" ip link set tmp-b name "$5" mtu "${7:-1500}" up
    in_ns "$1" ip addr add "$3" dev "$2"
    in_ns "$4" ip addr add "$6" dev "$5"
}

say() { printf '%-5s %s\n' "$1" "$2"; }
passed=0
failed=0
check() {
    if "$@"; then passed=$((passed + 1)); else failed=$((failed + 1)); fi
}
# expect DESCRIPTION PATTERN COMMAND...: COMMAND's output matches PATTERN.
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
# wait_until SECONDS COMMAND...: retries COMMAND until it succeeds.
wait_until() {
    local deadline=$((SECONDS + $1))
    shift
    until "$@" >/dev/null 2>&1; do
        [ "$SECONDS" -lt "$deadline" ] || return 1
        sleep 0.2
    done
}
# soon DESCRIPTION SECONDS COMMAND...: COMMAND succeeds within SECONDS.
soon() {
    local what=$1 start=$SECONDS
    shift
    if wait_until "$@"; then
        say PASS "$what (after $((SECONDS - start)) s)"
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

newns h1
newns h2
newns h3
newns r1
newns r3
newns u1
newns u2
newns u3
hosts=("" "$h1" "$h2" "$h3")
units=("" "$u1" "$u2" "$u3")
for n in 1 2 3; do
    mkdir -p "$work/h$n"
    debian_rp_filter "${hosts[n]}" "$work/h$n/udev.log"
done

pair "$h1" eth0 192.168.50.1/24 "$h2" eth0 192.168.50.2/24
# A path narrower than the uplinks at both ends: each host derives the full
# route MTU from its own uplink, and only MTU discovery learns the path's.
pair "$h1" eth1 192.168.51.1/24 "$r1" a 192.168.51.254/24
pair "$r1" m 192.168.52.1/24 "$r3" m 192.168.52.3/24 1300
pair "$r3" b 192.168.53.254/24 "$h3" eth1 192.168.53.3/24
for r in "$r1" "$r3"; do in_ns "$r" sh -c 'echo 1 >/proc/sys/net/ipv4/ip_forward'; done
in_ns "$r1" ip route add 192.168.53.0/24 via 192.168.52.3
in_ns "$r3" ip route add 192.168.51.0/24 via 192.168.52.1
in_ns "$h1" ip route add 192.168.53.0/24 via 192.168.51.254
in_ns "$h3" ip route add 192.168.51.0/24 via 192.168.53.254
# Like real hosts, a default route out of the uplink, where the stack
# firewall drops anything of a network.
in_ns "$h1" ip route add default via 192.168.50.2
in_ns "$h2" ip route add default via 192.168.50.1
in_ns "$h3" ip route add default via 192.168.53.254
# Hosts do not forward between their uplinks, so that each pair of hosts
# has the one path the topology draws, and iroh finds no other.
for h in "$h1" "$h2" "$h3"; do
    in_ns "$h" nft -f - <<'EOF'
table inet harness {
  chain forward {
    type filter hook forward priority -10; policy accept;
    iifname { "eth0", "eth1", "wan0" } oifname { "eth0", "eth1", "wan0" } drop
  }
}
EOF
done
for n in 1 2 3; do
    pair "${hosts[n]}" arsvc0 172.31.0.1/30 "${units[n]}" eth0 172.31.0.2/30
    in_ns "${units[n]}" ip route add default via 172.31.0.1
done
# The member addresses and routes a unit's guest carries (network.guest).
member() {
    in_ns "$1" ip addr add "$3/32" dev eth0
    in_ns "$1" ip route add "$2" via 172.31.0.1 src "$3" mtu 1414
}
member "$u1" 10.77.0.0/24 10.77.0.2
member "$u1" 10.79.0.0/24 10.79.0.2
member "$u2" 10.77.0.0/24 10.77.0.18
member "$u2" 10.78.0.0/24 10.78.0.18
member "$u3" 10.77.0.0/24 10.77.0.34
member "$u3" 10.79.0.0/24 10.79.0.34

# The emulated WAN between h2 and h3, as the benchmark makes it.
wan_ready=false
if [ -n "$bench" ]; then
    "$bench" wire --netns-a "/proc/$h2/ns/net" --netns-b "/proc/$h3/ns/net" --name wan0 \
        --delay-ms 25 --loss 0.005 --ready-file "$work/wire.ready" 2>"$work/wire.log" &
    wait_until 10 test -e "$work/wire.ready"
    in_ns "$h2" sh -c 'ip addr add 192.168.54.2/24 dev wan0 && ip link set wan0 up'
    in_ns "$h3" sh -c 'ip addr add 192.168.54.3/24 dev wan0 && ip link set wan0 up'
    wan_ready=true
fi

digest=sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
arsonist() {
    local n=$1
    shift
    in_ns "${hosts[n]:-$h1}" "$bin" --config "$work/h$n.toml" "$@"
}
# The keys, made by `arsonist mesh init` from a first configuration.
for n in 1 2 3 4; do
    mkdir -p "$work/h$n/state"
    cat >"$work/h$n.toml" <<EOF
state_dir = "$work/h$n/state"
[stacks]
kernel = "example.org/kernel@$digest"
[mesh]
name = "arson-$n"
key_file = "$work/h$n/mesh.key"
EOF
    arsonist "$n" mesh init >"$work/h$n/id"
done
id() { cat "$work/h$1/id"; }

# [spec:ars:req:mesh.key/test]
echo "== mesh.key"
check expect "mesh init made a key only root may read" "^-rw------- 1 0 0 65 " ls -ln "$work/h1/mesh.key"
check expect "mesh id prints the EndpointId mesh init printed" "^$(id 1)$" arsonist 1 mesh id
check expect "mesh init never replaces a key" "already exists" arsonist 1 mesh init
check expect "and left it as it was" "^$(id 1)$" arsonist 1 mesh id
check expect "EndpointIds are 64 hex digits" "^[0-9a-f]{64}$" id 2

# host N's configuration; EXTRA is appended.
config() {
    local n=$1 uplink=$2 addresses=$3 networks=$4
    cat >"$work/h$n.toml" <<EOF
state_dir = "$work/h$n/state"
[network]
subnet = "172.30.0.0/16"
uplink = "$uplink"
[stacks]
kernel = "example.org/kernel@$digest"
subnet = "172.31.0.0/24"
[mesh]
name = "arson-$n"
key_file = "$work/h$n/mesh.key"
[mesh.hosts]
$(for m in 1 2 3 4; do [ "$m" = "$n" ] || echo "arson-$m = \"$(id "$m")\""; done)
[mesh.addresses]
$addresses
[networks.fdb]
subnet = "10.77.0.0/24"
transport = "direct"
hosts = { arson-1 = "10.77.0.0/28", arson-2 = "10.77.0.16/28", arson-3 = "10.77.0.32/28", arson-4 = "10.77.0.48/28" }
names = { db = "u3.arson-3" }
$networks
EOF
}
spare() {
    printf '[networks.spare]\nsubnet = "10.79.0.0/24"\ntransport = "%s"\nhosts = { arson-1 = "10.79.0.0/28", arson-3 = "10.79.0.32/28" }\n' "$1"
}
logs='[networks.logs]
subnet = "10.78.0.0/24"
transport = "any"
hosts = { arson-2 = "10.78.0.16/28", arson-4 = "10.78.0.48/28" }'
config 1 eth0 'arson-2 = ["192.168.50.2:7843"]
arson-3 = ["192.168.53.3:7843"]' "$(spare direct)"
config 2 eth0 'arson-3 = ["192.168.54.3:7843"]' "$logs"
config 3 "$($wan_ready && echo wan0 || echo eth1)" '' "$(spare any)"
config 4 eth0 'arson-2 = ["192.168.50.2:7843"]' "$logs"

# Registers unit uN on host N under the stacks lock, each file replaced
# whole, as `stack up` would; `stack up` would then reload the firewall.
register() {
    local n=$1
    local networks=$2 members=$3 dir=$work/h$n/state/stacks
    mkdir -p "$dir/s$n"
    cat >"$dir/s$n/stack.json.new" <<EOF
{ "name": "s$n", "services": { "u$n": { "image": "example.org/u$n@$digest", "networks": { $networks } } } }
EOF
    cat >"$dir/addresses.json.new" <<EOF
{ "stacks": { "s$n": { "u$n": 0 } }, "members": { $members } }
EOF
    flock "$dir/stacks.lock" sh -c "mv '$dir/s$n/stack.json.new' '$dir/s$n/stack.json' &&
        mv '$dir/addresses.json.new' '$dir/addresses.json'"
}
# Removes host N's stack as `stack down` would.
unregister() {
    local dir=$work/h$1/state/stacks
    echo '{ "stacks": {} }' >"$dir/addresses.json.new"
    flock "$dir/stacks.lock" sh -c "rm '$dir/s$1/stack.json' && mv '$dir/addresses.json.new' '$dir/addresses.json'"
}
ports='["5201/tcp", "5201/udp", "4500/tcp", "4500/udp"]'
served="5201/tcp 5201/udp 4500/tcp 4500/udp"
held() { echo "{ \"address\": \"$1\", \"stack\": \"s$2\", \"unit\": \"u$2\" }"; }
# u1 links u3 by the name db, which the hosts' configurations map to it.
register 1 "\"fdb\": { \"serve\": $ports, \"links\": { \"u2.arson-2\": $ports, \"db\": $ports } },
    \"spare\": {}" \
    "\"fdb\": { \"u1\": $(held 10.77.0.2 1) }, \"spare\": { \"u1\": $(held 10.79.0.2 1) }"
register 2 "\"fdb\": { \"serve\": $ports, \"links\": { \"u1.arson-1\": $ports, \"u3.arson-3\": $ports } },
    \"logs\": { \"serve\": [\"4500/udp\"] }" \
    "\"fdb\": { \"u2\": $(held 10.77.0.18 2) }, \"logs\": { \"u2\": $(held 10.78.0.18 2) }"
# u3 is registered by the network.directory checks, once the meshes run.
register3() {
    register 3 "\"fdb\": { \"serve\": $ports, \"links\": { \"u1.arson-1\": $ports, \"u2.arson-2\": $ports } },
    \"spare\": { \"serve\": [\"4500/udp\"] }" \
        "\"fdb\": { \"u3\": $(held 10.77.0.34 3) }, \"spare\": { \"u3\": $(held 10.79.0.34 3) }"
    arsonist 3 stack network up >/dev/null
}

for n in 1 2 3; do
    nsenter --target "${units[n]}" --net --mount -- python3 -I "$probe" serve "u$n" tcp:4500 udp:4500 \
        >"$work/u$n.log" 2>&1 &
done
for n in 1 2 3; do wait_until 10 grep -q listening "$work/u$n.log"; done

mesh_pids=("" "" "" "")
# Started with nsenter itself, not a function, so that $! is the mesh:
# a function would run in a subshell that a signal kills, orphaning it.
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
# peer_field N PEER FIELD: a field of host N's status for PEER.
peer_field() {
    status "$1" | python3 -c "import json,sys; p=[p for p in json.load(sys.stdin)['peers'] if p['name']=='$2'][0]; print(json.dumps(p['$3']))"
}
connected() { [ "$(peer_field "$1" "$2" state)" = '"connected"' ]; }
dropped() {
    status "$1" | python3 -c "
import json,sys
s=json.load(sys.stdin)
d=dict(s['dropped']) if '$2'=='-' else dict([p for p in s['peers'] if p['name']=='$2'][0]['dropped'])
print(d.get('$3', 0))"
}
# counted N PEER REASON: host N's status, rewritten each second, counts a
# REASON for PEER ("-": for no peer).
counted() { [ "$(dropped "$@")" -gt 0 ] 2>/dev/null; }
send() {
    local n=$1
    shift
    in_ns "${units[n]}" python3 -I "$probe" send "$@"
}
# entry N PEER NETWORK MEMBER: what host N's mesh keeps of MEMBER as PEER
# announced it, its address and served ports, or "none".
entry() {
    python3 - "$work/h$1/state/mesh/directory.json" "$2" "$3" "$4" <<'EOF'
import json, sys
path, peer, network, member = sys.argv[1:]
try:
    e = json.load(open(path))[peer]["networks"][network]["members"][member]
    print(e["address"], *e.get("serve", []))
except (OSError, KeyError, ValueError):
    print("none")
EOF
}
entry_is() { [ "$(entry "$1" "$2" "$3" "$4")" = "$5" ]; }
# resolved N NETWORK MEMBER: the address host N's stack firewall and links
# gate resolve MEMBER to, from the directory the mesh hands them, or "none".
resolved() {
    python3 - "$work/h$1/state/stacks/directory.json" "$2" "$3" <<'EOF'
import json, sys
path, network, member = sys.argv[1:]
try:
    print(json.load(open(path))[network][member])
except (OSError, KeyError, ValueError):
    print("none")
EOF
}
resolves_to() { [ "$(resolved "$1" "$2" "$3")" = "$4" ]; }
# links_to N ADDRESS: how many rules host N's stack firewall has that let
# its unit open ADDRESS.
links_to() {
    in_ns "${hosts[$1]}" nft list chain ip arsonist_stacks network_links | grep -c "ip daddr $2 " || true
}
linked() { [ "$(links_to "$@")" -gt 0 ]; }
unlinked() { [ "$(links_to "$@")" = 0 ]; }
# let_through N ADDRESS / unlet N ADDRESS: lets host N's unit open ADDRESS
# whatever its links and the directory say, and takes that back.
let_through() {
    in_ns "${hosts[$1]}" nft insert rule ip arsonist_stacks network_links ip daddr "$2" accept
}
unlet() {
    in_ns "${hosts[$1]}" sh -c "nft -a list chain ip arsonist_stacks network_links |
        sed -n 's/.*daddr $2 accept # handle \([0-9]*\)$/\1/p' |
        xargs -r -n1 nft delete rule ip arsonist_stacks network_links handle"
}
# gate N: what the links gate holds host N's unit sN for, as `stack ps`
# reads it with the same resolution the supervisor uses. systemd is out
# of reach in the namespace, so a systemctl that knows no unit stands in.
mkdir -p "$work/bin"
printf '#!/bin/sh\nexit 0\n' >"$work/bin/systemctl"
chmod +x "$work/bin/systemctl"
gate() {
    in_ns "${hosts[$1]}" env PATH="$work/bin:$PATH" "$bin" --config "$work/h$1.toml" stack ps "s$1" |
        grep 'waits for' || echo "waits for nothing"
}
released() { [ "$(gate "$1")" = "waits for nothing" ]; }
# shown LABEL FILE: prints FILE line by line under LABEL.
shown() {
    while IFS= read -r line; do say INFO "$1| $line"; done <"$2"
}
# status_of N PEER: the lines of host N's `mesh status` about PEER.
status_of() {
    arsonist "$1" mesh status | awk -v p="$2 " 'index($0, p) == 1 { on = 1 } /^$/ { on = 0 } on'
}
# status_line N PEER [FIELD]: PEER's first line, or its FIELD line.
status_line() {
    if [ -n "${3:-}" ]; then status_of "$1" "$2" | grep -E "^  $3 "; else status_of "$1" "$2" | head -1; fi
}
# checked N NETWORK: runs `mesh check NETWORK` on host N into a file,
# with its exit status, and shows it.
checked() {
    local out="$work/check-h$1-$2.txt"
    arsonist "$1" mesh check "$2" >"$out" 2>&1 && echo "exit 0" >>"$out" || echo "exit $?" >>"$out"
    shown "h$1 mesh check $2" "$out"
}
# pair_line N NETWORK PEER: PEER's line of host N's last `mesh check NETWORK`.
pair_line() { grep -E "^  $3  " "$work/check-h$1-$2.txt"; }

# installed CONFIG: `arsonist install` for CONFIG on h1, in a mount
# namespace of its own where /etc/systemd/system and /etc/sysctl.d are
# directories of the harness's, and systemctl a stand-in that records
# what it is asked and whether the mesh's sysctl.d file was there then.
# networks-acceptance.sh runs it under the host's systemd.
inst=$work/install
mkdir -p "$inst/units" "$inst/sysctl.d" "$inst/bin" "$inst/empty"
cat >"$inst/bin/systemctl" <<'EOF'
#!/bin/sh
f=/etc/sysctl.d/90-arsonist-mesh.conf
echo "$* ($([ -e $f ] && echo with || echo without) the sysctl.d file)" >>"$SYSTEMCTL_LOG"
EOF
chmod +x "$inst/bin/systemctl"
installed() {
    in_ns "$h1" unshare --mount -- sh -c 'mount --bind "$1/units" /etc/systemd/system &&
        mount --bind "$1/sysctl.d" /etc/sysctl.d &&
        exec env PATH="$1/bin:$PATH" SYSTEMCTL_LOG="$1/systemctl.log" "$2" --config "$3" install' \
        sh "$inst" "$bin" "$1"
}
# exec_start UNIT: what install's UNIT runs.
exec_start() { sed -n 's/^ExecStart=//p' "$inst/units/$1"; }
# udev_sysctl DIR: arsmesh0's and arswg0's rp_filter after udev's
# systemd-sysctl run, on devices of those names made where default's is
# 2, as on Debian 13, with DIR as /etc/sysctl.d: the vendor's
# 50-default.conf sets net.ipv4.conf.*.rp_filter = 2.
udev_sysctl() {
    in_ns "$sy" unshare --mount -- sh -c 'mount --bind "$1" /etc/sysctl.d &&
        for d in arsmesh0 arswg0; do
            ip link del "$d" 2>/dev/null
            ip link add "$d" type dummy &&
                /usr/lib/systemd/systemd-sysctl --prefix="/net/ipv4/conf/$d" &&
                cat "/proc/sys/net/ipv4/conf/$d/rp_filter"
        done | tr "\n" " "' sh "$1"
}

# [spec:ars:req:host.operations.reconcile/test]
# [spec:ars:req:network.wireguard/test]
echo "== arsonist install on a host with [mesh]"
check expect "install with h1's configuration" "enabled 0 slot" installed "$work/h1.toml"
shown "systemctl, as install ran it" "$inst/systemctl.log"
check expect "it wrote arsonist-mesh.service and arsonist-stack-network.service" \
    "^arsonist-mesh.service arsonist-stack-network.service $" \
    sh -c "ls '$inst/units' | grep -E '^arsonist-(mesh|stack-network)\.service$' | tr '\n' ' '"
check expect "the mesh's unit runs the mesh as this harness does each host's" \
    "^$bin --config $(realpath "$work/h1.toml") mesh run$" exec_start arsonist-mesh.service
check expect "and requires the stack firewall's, which loads it as this harness does" \
    "^$bin --config $(realpath "$work/h1.toml") stack network up$" exec_start arsonist-stack-network.service
check expect "which the mesh's unit requires" "^Requires=arsonist-stack-network.service$" \
    grep '^Requires=' "$inst/units/arsonist-mesh.service"
check expect "it reloaded the units, enabled and started host networking and the image timer, and queued an image update" \
    "^daemon-reload .*;enable --now arsonist-network.service arsonist-images.timer .*;start --no-block arsonist-images.service " \
    tr '\n' ';' <"$inst/systemctl.log"
check expect "then enabled and started both, with the sysctl.d file already written" \
    "^enable --now --no-block arsonist-stack-network.service arsonist-mesh.service \(with the sysctl.d file\)$" \
    grep 'arsonist-mesh' "$inst/systemctl.log"
check expect "the file sets rp_filter 0 on both of the mesh's devices by name" \
    "^net.ipv4.conf.arsmesh0.rp_filter = 0;net.ipv4.conf.arswg0.rp_filter = 0;$" \
    sh -c "grep -v '^#' '$inst/sysctl.d/90-arsonist-mesh.conf' | tr '\n' ';'"
newns sy
in_ns "$sy" sh -c 'echo 2 >/proc/sys/net/ipv4/conf/default/rp_filter'
check expect "udev's systemd-sysctl run leaves devices of those names at 0 with it" "^0 0 $" udev_sysctl "$inst/sysctl.d"
check expect "where without it, the vendor's glob sets 2" "^2 2 $" udev_sysctl "$inst/empty"
sed '/^\[mesh\]$/,$d' "$work/h1.toml" >"$work/h1-nomesh.toml"
: >"$inst/systemctl.log"
check expect "install without [mesh]" "enabled 0 slot" installed "$work/h1-nomesh.toml"
check expect "stops and disables the mesh's unit" \
    "^disable --now --no-block arsonist-mesh.service \(without the sysctl.d file\)$" grep 'arsonist-mesh' "$inst/systemctl.log"
check expect "and removes it and the sysctl.d file" "^gone gone$" \
    sh -c "echo \$([ -e '$inst/units/arsonist-mesh.service' ] || echo gone) \$([ -e '$inst/sysctl.d/90-arsonist-mesh.conf' ] || echo gone)"
kill "$sy"

# [spec:ars:req:network.throughput/test]
echo "== the stack firewall and the routes"
check expect "the mesh refuses to start without the stack firewall" "stack firewall is not loaded" \
    arsonist 1 mesh run
check expect "and made no device" "does not exist" in_ns "$h1" ip link show arsmesh0
for n in 1 2 3; do
    arsonist "$n" network up >/dev/null
    arsonist "$n" stack network up >/dev/null
    start_mesh "$n"
done
for n in 1 2 3; do wait_until 10 in_ns "${hosts[n]}" ip link show arsmesh0; done
routes() { in_ns "$h1" ip -4 route show dev arsmesh0 | cut -d' ' -f1 | tr '\n' ' '; }
check expect "mesh_routes_up routed the other hosts' blocks to arsmesh0" \
    "^10.77.0.16/28 10.77.0.32/28 10.77.0.48/28 10.79.0.32/28 $" routes
check expect "and none of this host's own" "^none$" \
    sh -c "in_ns() { nsenter --target \"\$1\" --net --mount -- ip -4 route show dev arsmesh0; }; in_ns $h1 | grep -E '^10\.7[79]\.0\.0/' || echo none"
check expect "arsmesh0 has the route MTU" "mtu 1414" in_ns "$h1" ip link show arsmesh0
offloads() { in_ns "$h1" ethtool -k arsmesh0 | grep -E '^(tcp-segmentation-offload|tx-udp-segmentation|tx-checksumming):' | tr -s '\n ' ' '; }
check expect "and TCP and UDP segmentation offload with checksums" \
    "tx-checksumming: on .*tcp-segmentation-offload: on .*tx-udp-segmentation: on" offloads
check expect "stack network down refuses while arsmesh0 and arswg0 exist" \
    "mesh's devices still exist \(.*arsmesh0, arswg0" arsonist 1 stack network down
# [spec:ars:req:network.wireguard/test]
# zeroed N: udev, emulated, has written 2 on host N's arsmesh0 since the
# mesh made it, and the mesh's devices there have rp_filter 0 again.
zeroed() {
    grep -q " arsmesh0$" "$work/h$1/udev.log" && [ "$(in_ns "${hosts[$1]}" sh -c '
        for d in arsmesh0 arswg0; do
            [ ! -e /proc/sys/net/ipv4/conf/$d ] || cat /proc/sys/net/ipv4/conf/$d/rp_filter
        done' | sort -u)" = 0 ]
}
for n in 1 2 3; do
    check soon "h$n's mesh runs its devices with rp_filter 0, over the 2 udev writes after" 5 zeroed "$n"
done

# [spec:ars:req:mesh.membership/test]
# [spec:ars:req:network.agreement+1/test]
# [spec:ars:req:mesh.relays+2/test]
echo "== mesh.membership and network.agreement"
check soon "h1 connected to h2" 20 connected 1 arson-2
check soon "h1 connected to h3" 20 connected 1 arson-3
check soon "h3 connected to h1" 20 connected 3 arson-1
check expect "with no relays listed, h1's path to h2 is direct" '^"direct"$' peer_field 1 arson-2 path
check expect "and to h3" '^"direct"$' peer_field 1 arson-3 path
check expect "h1 and h2 carry fdb" '^\["fdb"\]$' peer_field 1 arson-2 carried
# [spec:ars:req:network.wireguard/test]
if [ -e /sys/module/wireguard ]; then
    check expect "both have kernel WireGuard, arswg0 at the uplink's MTU less 80" "^1420$" \
        in_ns "$h1" cat /sys/class/net/arswg0/mtu
    on_carriage() { [ "$(peer_field 1 arson-2 link)" = '"carriage"' ]; }
    wg_peers() {
        in_ns "$h1" python3 -I "$here/mesh-netns-wg.py" show |
            python3 -c 'import json,sys; print(json.load(sys.stdin)["peers"])'
    }
    check soon "but on their 1500-byte LAN the pair stays on the carriage" 20 on_carriage
    check expect "with no WireGuard peer configured" '^\[\]$' wg_peers
fi
check expect "h1 and h3 carry fdb only" '^\["fdb"\]$' peer_field 1 arson-3 carried
check expect "h1 refuses spare with h3 and reports it" 'spare.*differently' peer_field 1 arson-3 refused
check expect "h3 refuses it too" 'spare.*differently' peer_field 3 arson-1 refused
check expect "the refusal is logged" "network spare is not carried between this host and arson-3" \
    cat "$work/h1/mesh.log"
check expect "an EndpointId no host lists is refused" "^refused" \
    in_ns "$h1" "$rogue" "$work/h4.toml" arson-2 192.168.50.2:7843 stranger
check expect "and the refusal is logged" "refused a connection from [0-9a-f]{64}: it is not in \[mesh.hosts\]" \
    cat "$work/h2/mesh.log"
check expect "a host with no address for arson-4 waits for it" "no address or relay for arson-4" \
    cat "$work/h1/mesh.log"

# [spec:ars:req:network.directory/test]
echo "== network.directory"
check soon "h1 has u2.arson-2 as h2 announced it, with its address and served ports" 10 \
    entry_is 1 arson-2 fdb u2.arson-2 "10.77.0.18 $served"
check soon "h2 has u1.arson-1" 10 entry_is 2 arson-1 fdb u1.arson-1 "10.77.0.2 $served"
check soon "and h3 too" 10 entry_is 3 arson-1 fdb u1.arson-1 "10.77.0.2 $served"
check soon "h1's mesh handed u2.arson-2 to its firewall and links gate" 10 resolves_to 1 fdb u2.arson-2 10.77.0.18
check expect "h1 announced nothing on spare to h3, which does not carry it alike" "^none$" \
    entry 3 arson-1 spare u1.arson-1
check soon "h1's firewall follows: u1 may open u2" 10 linked 1 10.77.0.18
check expect "h3 has registered no member yet: h1 has no link to u3's address" "^0$" links_to 1 10.77.0.34
check expect "so u1 -> u3 is dropped at h1" "^silent$" send 1 udp 10.77.0.34 4500 --timeout 1
# [spec:ars:req:network.aliases/test]
check expect "and the links gate holds u1 for db, which names u3.arson-3" \
    "^ *waits for db \(u3.arson-3\) on network fdb$" gate 1
register3
check soon "once h3 registers u3, h3 announces it and h1 has it" 10 \
    entry_is 1 arson-3 fdb u3.arson-3 "10.77.0.34 $served"
check soon "h1's firewall gains the link to u3, which u1 links as db" 10 linked 1 10.77.0.34
check expect "and u1 -> u3 gets through" "^u3 saw 10.77.0.2$" send 1 udp 10.77.0.34 4500 --tag announced
check soon "and the links gate releases u1" 10 released 1
unregister 3
arsonist 3 stack network up >/dev/null
check soon "h3 removes u3: h1's directory drops it" 10 entry_is 1 arson-3 fdb u3.arson-3 none
check soon "and h1's firewall the link" 10 unlinked 1 10.77.0.34
check expect "and the links gate holds u1 again" "^ *waits for db \(u3.arson-3\) on network fdb$" gate 1
register3
check soon "registered again" 10 linked 1 10.77.0.34
# The rogue speaks for arson-4, which h2 lists, and announces in one message
# an entry it may make and three it may not.
in_ns "$h1" "$rogue" "$work/h4.toml" arson-2 192.168.50.2:7843 announce --omit logs \
    fdb:ok.arson-4:10.77.0.50:4500/tcp,4500/udp \
    fdb:forged.arson-1:10.77.0.3 \
    fdb:outside.arson-4:10.77.0.18 \
    logs:late.arson-4:10.78.0.50 >"$work/rogue-announce.out" 2>&1
check expect "the rogue announced" "^announced 4$" cat "$work/rogue-announce.out"
check soon "h2 kept the entry arson-4 may make, with its ports" 5 \
    entry_is 2 arson-4 fdb ok.arson-4 "10.77.0.50 4500/tcp 4500/udp"
for refused in "forged.arson-1 on network fdb: the name is not under arson-4" \
    "outside.arson-4 at 10.77.0.18 on network fdb: not a member address of arson-4's block 10.77.0.48/28" \
    "late.arson-4 on network logs: the two hosts do not both carry it"; do
    check expect "and refused, from the same message" "$refused" grep -F "arson-4 announced: $refused" "$work/h2/mesh.log"
done
check expect "none of which h2 keeps" "^none none none$" sh -c "
    for m in fdb:forged.arson-1 fdb:outside.arson-4 logs:late.arson-4; do
        python3 -c \"import json,sys; d=json.load(open('$work/h2/state/mesh/directory.json'))['arson-4']['networks']; print(d.get(sys.argv[1], {}).get('members', {}).get(sys.argv[2], 'none'))\" \${m%%:*} \${m#*:}
    done | tr '\n' ' ' | sed 's/ $//'"

# [spec:ars:req:mesh.status/test]
echo "== mesh.status"
for n in 1 2 3; do
    arsonist "$n" mesh status >"$work/status-h$n.txt" 2>&1 || true
    shown "h$n mesh status" "$work/status-h$n.txt"
done
check expect "h1 shows arson-2 connected on its direct path, with the RTT and path MTU" \
    "^arson-2 [0-9a-f]{10}: connected, direct 192\.168\.50\.2:7843, rtt [0-9.]+ ms, path mtu [0-9]+" \
    grep "^arson-2 " "$work/status-h1.txt"
check expect "and arson-3 at the address h1 dials" "^arson-3 [0-9a-f]{10}: connected, direct 192\.168\.53\.3:7843, rtt" \
    grep "^arson-3 " "$work/status-h1.txt"
check expect "h3 shows arson-1 at the address it connected from" \
    "^arson-1 [0-9a-f]{10}: connected, direct 192\.168\.51\.1:7843, rtt" grep "^arson-1 " "$work/status-h3.txt"
check expect "and arson-4, which no mesh runs, disconnected" "^arson-4 [0-9a-f]{10}: disconnected" \
    grep "^arson-4 " "$work/status-h1.txt"
check expect "the networks carried and refused with arson-3, and why" \
    "networks   carries fdb; refuses spare: the two hosts define it differently" status_line 1 arson-3 networks
check expect "how many members h1's directory holds of arson-3" "directory  fdb 1$" status_line 1 arson-3 directory
# [spec:ars:req:network.wireguard/test]
check expect "and what carries its packets: on 1500-byte paths, the carriage" "link +carriage$" \
    status_line 1 arson-3 link
check expect "and h2's of the rogue, from what it accepted" "directory  fdb 1$" status_line 2 arson-4 directory
status_json() {
    arsonist "$1" mesh status --json | python3 -c "
import json, sys
s = json.load(sys.stdin)
p = [p for p in s['peers'] if p['name'] == '$2'][0]
print(p['state'], p['path'], p['remote'], p['rtt_ms'] > 0, p['max_packet'], json.dumps(p['directory']), s['age_secs'] < 5)"
}
check expect "mesh status --json gives the same, with the directory's counts and the status's age" \
    '^connected direct 192\.168\.50\.2:7843 True [0-9]+ \{"fdb": 1\} True$' status_json 1 arson-2
check expect "the status file is root's alone" "^-rw------- 1 0 0 " ls -ln "$work/h1/state/mesh/status.json"

# [spec:ars:req:mesh.check/test]
echo "== mesh.check"
checked 1 fdb
check expect "h1 and arson-2: a direct path, with its address and RTT" \
    "^  arson-2  direct 192\.168\.50\.2:7843, rtt [0-9.]+ ms$" pair_line 1 fdb arson-2
check expect "h1 and arson-3: a direct path" "^  arson-3  direct 192\.168\.53\.3:7843, rtt [0-9.]+ ms$" \
    pair_line 1 fdb arson-3
check expect "h1 and arson-4, unlisted in [mesh.addresses], with no relay: why neither" \
    "^  arson-4  neither: this host has no address for it in \[mesh.addresses\] and no relay" \
    pair_line 1 fdb arson-4
check expect "a pair without a path fails the check" "^exit 1$" tail -1 "$work/check-h1-fdb.txt"
checked 1 spare
check expect "h1 and arson-3 on spare: the agreement mismatch, though they connect" \
    "^  arson-3  neither: spare is not carried between them: the two hosts define it differently .*; connected direct 192\.168\.53\.3:7843" \
    pair_line 1 spare arson-3
checked 3 fdb
check expect "h3, with no addresses, reaches arson-1 on the path arson-1 opened" \
    "^  arson-1  direct 192\.168\.51\.1:7843, rtt [0-9.]+ ms \(the path it opened" pair_line 3 fdb arson-1
check expect "each host tests its own pairs only" "run \`arsonist mesh check fdb\` on each member host" \
    grep "pairs only" "$work/check-h3-fdb.txt"
check expect "h2 logged h1's probe" "arson-1 checked its path to this host" cat "$work/h2/mesh.log"
mkdir -p "$work/h5/state"
printf 'state_dir = "%s"\n[stacks]\nkernel = "example.org/kernel@%s"\n[mesh]\nname = "arson-5"\nkey_file = "%s"\n' \
    "$work/h5/state" "$digest" "$work/h5/mesh.key" >"$work/h5.toml"
arsonist 5 mesh init >"$work/h5/id"
# h1's configuration gains arson-5 in [mesh.hosts] and fdb, without a
# restart of its mesh.
cp "$work/h1.toml" "$work/h1.toml.running"
sed -i -e "/^\[mesh.hosts\]$/a arson-5 = \"$(id 5)\"" \
    -e 's|arson-4 = "10.77.0.48/28" }|arson-4 = "10.77.0.48/28", arson-5 = "10.77.0.64/28" }|' "$work/h1.toml"
checked 1 fdb
check expect "a host the running mesh's [mesh.hosts] does not list: why neither" \
    "^  arson-5  neither: the running mesh's \[mesh.hosts\] does not list it" pair_line 1 fdb arson-5
mv "$work/h1.toml.running" "$work/h1.toml"

# [spec:ars:req:network.carriage+1/test]
echo "== network.carriage"
check expect "u1 -> u2 over TCP" "^u2 saw 10.77.0.2$" send 1 tcp 10.77.0.18 4500 --tag carried
check expect "u2 -> u1 over UDP" "^u1 saw 10.77.0.18$" send 2 udp 10.77.0.2 4500 --tag carried
check expect "u1 -> u3 over UDP, through the narrow path" "^u3 saw 10.77.0.2$" send 1 udp 10.77.0.34 4500
check expect "u3 -> u1 over TCP" "^u1 saw 10.77.0.34$" send 3 tcp 10.77.0.2 4500
if $wan_ready; then
    check soon "h2 connected to h3 over the WAN" 30 connected 2 arson-3
    check expect "u3 -> u2 over TCP, through the WAN" "^u2 saw 10.77.0.34$" send 3 tcp 10.77.0.18 4500
fi
# The rogue speaks for arson-4, which h2 lists, but omits logs from its
# hello, and sends what no checked sender would.
status_of 2 arson-4 >"$work/rogue-before.txt"
shown "h2 mesh status, before the rogue sends" "$work/rogue-before.txt"
check expect "mesh status: h2 has dropped nothing from arson-4 yet" "^  dropped +none$" \
    grep dropped "$work/rogue-before.txt"
in_ns "$h1" "$rogue" "$work/h4.toml" arson-2 192.168.50.2:7843 send --omit logs \
    ipv6 \
    udp:10.77.0.2:10.77.0.18:4500:foreign-source \
    udp:10.77.0.200:10.77.0.18:4500:no-block-source \
    udp:10.77.0.50:10.77.0.34:4500:outside-block \
    udp:10.78.0.50:10.78.0.18:4500:not-carried \
    udp:10.77.0.50:10.77.0.18:4500:admitted >"$work/rogue.out" 2>&1
check expect "the rogue was heard" "^sent 6$" cat "$work/rogue.out"
check soon "h2 counted what it dropped" 3 counted 2 arson-4 received_network_not_carried
check expect "h2 refused logs with it, which it did not offer" 'logs' peer_field 2 arson-4 refused
check expect "a well-formed datagram from the rogue reached u2" "from 10.77.0.50 len [0-9]+ tag admitted" cat "$work/u2.log"
for reason in not_ipv4:1 source_outside_block:2 destination_outside_block:1 network_not_carried:1; do
    check expect "h2 dropped on receipt: ${reason%:*}" "^${reason#*:}$" dropped 2 arson-4 "received_${reason%:*}"
done
check expect "none of them reached u2" "^0$" sh -c "grep -cE 'tag (foreign-source|no-block-source|outside-block|not-carried)' '$work/u2.log' || true"
# [spec:ars:req:mesh.status/test]
status_of 2 arson-4 >"$work/rogue-after.txt"
shown "h2 mesh status, after" "$work/rogue-after.txt"
for reason in "1  received: not IPv4" "2  received: source outside the peer's block" \
    "1  received: destination outside this block" "1  received: network not carried"; do
    check expect "mesh status counts it: $reason" " $reason$" grep -F "$reason" "$work/rogue-after.txt"
done
check expect "and the datagram it admitted" "received 1," grep packets "$work/rogue-after.txt"

# [spec:ars:req:network.mtu/test]
# [spec:ars:req:network.datagrams/test]
echo "== network.mtu, on the path to h3 that carries only 1300-byte packets"
wide() { [ "$(peer_field 1 arson-2 max_packet)" = 1414 ] 2>/dev/null; }
check soon "on the LAN, MTU discovery reached what the uplink carries" 20 wide
# Over IPv4 the 1300-byte hop takes 1272 bytes of UDP payload, 1234 of datagram.
narrow() { local m; m=$(peer_field 1 arson-3 max_packet) && [ "$m" -gt 1162 ] && [ "$m" -le 1234 ]; }
check soon "MTU discovery found the narrow path's size" 20 narrow
max13=$(peer_field 1 arson-3 max_packet)
say INFO "the path from h1 to h3 carries packets of up to $max13 bytes; the route MTU is 1414"
in_ns "$u1" ip route flush cache
check expect "1328 bytes without DF are fragmented and arrive whole" "^u3 saw 10.77.0.2$" \
    send 1 udp 10.77.0.34 4500 --size 1300 --no-df --tag whole
check expect "u3 got all 1300 bytes in one datagram" "from 10.77.0.2 len 1300 tag whole" cat "$work/u3.log"
check expect "1328 bytes with DF get fragmentation-needed with the size, from h3's block" \
    "^unreachable [0-9.]+ from 10.77.0.32 code 4 mtu $max13$" send 1 udp 10.77.0.34 4500 --size 1300 --df
in_ns "$u1" ip route flush cache
shrunk_before=$(peer_field 1 arson-3 shrunk)
check expect "TCP with DF is re-segmented to fit, and its sender told the size" \
    "^unreachable [0-9.]+ from 10.77.0.32 code 4 mtu $max13$" send 1 tcp 10.77.0.34 4500 --size 1360 --tag resegmented
resegmented() { [ "$(peer_field 1 arson-3 shrunk)" -gt "$shrunk_before" ] 2>/dev/null; }
check soon "h1 counted the re-segmented TCP" 3 resegmented
check soon "and the segment arrived all the same" 3 grep -q "tcp 4500 from 10.77.0.2 len [0-9]* tag resegmented" "$work/u3.log"

# [spec:ars:req:network.transport/test]
# [spec:ars:req:network.failure/test]
echo "== network.transport and network.failure"
check expect "fdb is direct-only, and h1 sends on it only over the direct path" '^"direct"$' peer_field 1 arson-3 path
check expect "spare, which h1 and h3 do not both carry: u3's address there is unknown at h1, which drops" \
    "^silent$" send 1 udp 10.79.0.34 4500 --timeout 1
let_through 1 10.79.0.34
check expect "and one let past h1's firewall gets host unreachable at once, from h3's block" \
    "^unreachable [0-9.]+ from 10.79.0.32 code 1$" send 1 udp 10.79.0.34 4500
unlet 1 10.79.0.34
check soon "and counted" 3 counted 1 arson-3 unreachable_not_carried
stop_mesh 2
lost() { ! connected "$@"; }
check soon "h1 heard at once that h2 stopped" 2 lost 1 arson-2
check expect "h2 stopped: a new TCP connection to u2 fails at once, from h2's block" \
    "^unreachable [0-9.]+ from 10.77.0.16 code 1$" send 1 tcp 10.77.0.18 4500
check expect "and UDP to u2" "^unreachable [0-9.]+ from 10.77.0.16 code 1$" \
    send 1 udp 10.77.0.18 4500 --tag outage
# [spec:ars:req:mesh.check/test]
checked 1 fdb
check expect "mesh check: h1's probe of the stopped arson-2 times out" \
    "^  arson-2  neither: no answer in time at its addresses or relays" pair_line 1 fdb arson-2
check expect "the status shows it disconnected" "^arson-2 [0-9a-f]{10}: disconnected" status_line 1 arson-2
start_mesh 2
check soon "h2 is back" 20 connected 1 arson-2
check expect "h2 back: u1 -> u2 again" "^u2 saw 10.77.0.2$" send 1 udp 10.77.0.18 4500 --tag after
check expect "nothing sent during the outage was queued and delivered" "^0$" \
    sh -c "grep -c 'tag outage' '$work/u2.log' || true"
# [spec:ars:req:network.failure.reset/test]
# Two TCP connections from u1 to a sink on u2, held across h2's loss: one
# sends while h2 is gone and h1 does not know it yet, the other once h1
# does. ICMP host unreachable would leave both retrying for minutes.
# Started with nsenter, which runs the probe in its own process, so that
# $! is the probe's, as the signals and kill below need.
nsenter --target "${units[2]}" --net --mount -- python3 -I "$probe" serve u2 sink:5201 \
    >"$work/u2-sink.log" 2>&1 &
sink=$!
wait_until 10 grep -q listening "$work/u2-sink.log"
hold() {
    nsenter --target "${units[1]}" --net --mount -- python3 -I "$probe" hold 10.77.0.18 5201 \
        --timeout "$2" >"$work/$1.log" 2>&1 &
}
hold in-flight 30
in_flight=$!
hold idle 3
idle=$!
wait_until 10 grep -q held "$work/in-flight.log"
wait_until 10 grep -q held "$work/idle.log"
stop_mesh 2 KILL
killed_at=$SECONDS
kill -USR1 "$in_flight"
check expect "h2 killed: until h1 notices, packets go unanswered" "^silent$" \
    send 1 udp 10.77.0.18 4500 --timeout 1
check soon "h1 noticed h2 was gone" 15 lost 1 arson-2
say INFO "h1 noticed h2 was gone after about $((SECONDS - killed_at)) s (the idle timeout is 6 s)"
check expect "then answers at once" "^unreachable [0-9.]+ from 10.77.0.16 code 1$" send 1 udp 10.77.0.18 4500
kill -USR1 "$idle"
wait "$idle" "$in_flight" || true
check expect "a TCP connection to u2 held idle: its next send is reset at once" \
    "^reset [0-9]{1,3}\.[0-9]+$" tail -n1 "$work/idle.log"
check expect "one that sent before h1 noticed: reset at its next retransmission after" \
    "^reset [0-9]+\.[0-9]+$" tail -n1 "$work/in-flight.log"
kill "$sink"
start_mesh 2
check soon "h2 is back" 20 connected 1 arson-2
# 10.77.0.200 is in fdb, in no host's block. The stack firewall drops a
# member's packet to it, since no link can name it, before it is routed.
check expect "an address no block covers: dropped by the stack firewall" "^silent$" \
    send 1 udp 10.77.0.200 4500 --timeout 1
in_ns "$h1" ip route add 10.77.0.200/32 dev arsmesh0
let_through 1 10.77.0.200
check expect "one that reaches the mesh gets host unreachable at once, from a remote block" \
    "^unreachable [0-9.]+ from 10.77.0.16 code 1$" send 1 udp 10.77.0.200 4500
unlet 1 10.77.0.200
in_ns "$h1" ip route del 10.77.0.200/32 dev arsmesh0
check soon "and counted" 3 counted 1 - unreachable_uncovered

# [spec:ars:req:network.directory/test]
echo "== network.directory across a restart, with the peer down"
check expect "h1's mesh keeps u3.arson-3 as h3 announced it" "^10.77.0.34 $served$" entry 1 arson-3 fdb u3.arson-3
check expect "in a file only root reads" "^-rw------- 1 0 0 " ls -ln "$work/h1/state/mesh/directory.json"
stop_mesh 3
stop_mesh 1
check expect "the directory outlives the mesh" "^10.77.0.34 $served$" entry 1 arson-3 fdb u3.arson-3
rm "$work/h1/state/stacks/directory.json"
arsonist 1 stack network up >/dev/null
check expect "without what the mesh hands it, h1's firewall has no link to u3" "^0$" links_to 1 10.77.0.34
check expect "and the links gate holds u1" "^ *waits for .*db \(u3.arson-3\) on network fdb" gate 1
start_mesh 1
check soon "h1's mesh, restarted while h3 is down, hands over u3.arson-3 again" 10 \
    resolves_to 1 fdb u3.arson-3 10.77.0.34
check soon "h1's firewall has the link to u3 again" 10 linked 1 10.77.0.34
check soon "the links gate releases u1" 10 released 1
check expect "though h3 is still down" '^"disconnected"$' peer_field 1 arson-3 state
check expect "the restart said what it kept" "holds 2 member" \
    grep -F "the directory holds 2 member(s) of other hosts from its last run" "$work/h1/mesh.log"
start_mesh 3
check soon "h3 is back" 20 connected 1 arson-3
check expect "and u1 -> u3 gets through" "^u3 saw 10.77.0.2$" send 1 udp 10.77.0.34 4500 --tag restarted

if [ -n "$bench" ]; then
    # [spec:ars:req:network.throughput/test]
    echo "== network.throughput: bulk TCP u1 -> u2 over the LAN veth, beside the prototype"
    # The benchmark's prototype of this carriage on an identical veth pair,
    # measured in turn with the mesh so that both see the same load on a
    # shared host.
    newns pa
    newns pb
    newns qa
    newns qb
    pair "$pa" eth0 192.168.60.1/24 "$pb" eth0 192.168.60.2/24
    pair "$pa" ua 10.88.1.1/24 "$qa" eth0 10.88.1.2/24
    pair "$pb" ub 10.88.2.1/24 "$qb" eth0 10.88.2.2/24
    for h in "$pa" "$pb"; do in_ns "$h" sh -c 'echo 1 >/proc/sys/net/ipv4/ip_forward'; done
    in_ns "$qa" ip route add default via 10.88.1.1
    in_ns "$qb" ip route add default via 10.88.2.1
    proto() {
        nsenter --target "$1" --net --mount -- "$bench" carriage --listen "192.168.60.$2:7900" \
            --peer "192.168.60.$3:7900" --seed "$2" --peer-seed "$3" --own-block "10.88.$2.0/24" \
            --peer-block "10.88.$3.0/24" --icmp-src "10.88.$2.1" --ready-file "$work/proto-$2.ready" \
            "${@:4}" >"$work/proto-$2.log" 2>&1 &
    }
    proto "$pb" 2 1
    proto_b=$!
    proto "$pa" 1 2 --connect
    proto_a=$!
    wait_until 30 test -e "$work/proto-1.ready"
    wait_until 30 test -e "$work/proto-2.ready"
    mds=$(python3 -c "import json; print(json.load(open('$work/proto-1.ready'))['max_datagram_size'])")
    in_ns "$pa" sh -c "ip link set arsmesh0 mtu $mds up && ip route add 10.88.2.0/24 dev arsmesh0 && ip link set ua mtu $mds"
    in_ns "$pb" sh -c "ip link set arsmesh0 mtu $mds up && ip route add 10.88.1.0/24 dev arsmesh0 && ip link set ub mtu $mds"
    in_ns "$qa" ip link set eth0 mtu "$mds"
    in_ns "$qb" ip link set eth0 mtu "$mds"
    nsenter --target "$u2" --net --mount -- "$bench" server --bind 10.77.0.18:5201 \
        >"$work/bench-server.log" 2>&1 &
    nsenter --target "$qb" --net --mount -- "$bench" server --bind 10.88.2.2:5201 \
        >"$work/bench-server-proto.log" 2>&1 &
    sleep 0.5
    # measure LABEL UNIT SERVER STREAMS PID_A PID_B: one 10 s bulk TCP
    # measurement, with the CPU of the two carriage processes.
    measure() {
        local out
        out=$(in_ns "$2" "$bench" client --to "$3" --mode tcp --streams "$4" --duration 10 --omit 2 \
            --cpu "a=$5" --cpu "b=$6" 2>>"$work/bench-client.log") || out='{}'
        python3 - "$1" "$4" "$out" >>"$work/throughput.tsv" <<'EOF'
import json, sys
label, streams, out = sys.argv[1], sys.argv[2], json.loads(sys.argv[3] or "{}")
gbit = out.get("goodput_bps", 0) / 1e9
cores = sum(v.get("cores", 0) for v in out.get("cpu", {}).values())
print(f"{label}\t{streams}\t{gbit:.2f}\t{cores:.2f}")
EOF
        say INFO "$(tail -1 "$work/throughput.tsv" | awk -F'\t' '{ printf "%s, %s stream(s): %s Gbit/s, carriages %s cores (%.2f cores per Gbit/s)", $1, $2, $3, $4, ($3 > 0 ? $4 / $3 : 0) }')"
    }
    unfirewalled() {
        for n in 1 2; do in_ns "${hosts[n]}" sh -c 'nft delete table ip arsonist_stacks; nft delete table ip6 arsonist_stacks' 2>/dev/null || true; done
    }
    refirewalled() {
        for n in 1 2; do arsonist "$n" stack network up >/dev/null; done
    }
    for round in 1 2; do
        for streams in 1 4; do
            measure "mesh with the stack firewall" "$u1" 10.77.0.18:5201 "$streams" "${mesh_pids[1]}" "${mesh_pids[2]}"
            unfirewalled
            measure "mesh, firewall unloaded" "$u1" 10.77.0.18:5201 "$streams" "${mesh_pids[1]}" "${mesh_pids[2]}"
            refirewalled
            measure "prototype" "$qa" 10.88.2.2:5201 "$streams" "$proto_a" "$proto_b"
        done
    done
    check expect "with the firewall out of the way, as the prototype has none, the mesh carries at least 70% of the prototype's bulk TCP" \
        "^ok" python3 - "$work/throughput.tsv" <<'EOF'
import sys
rows = [l.rstrip("\n").split("\t") for l in open(sys.argv[1]) if l.strip()]
def best(label, streams):
    return max((float(r[2]) for r in rows if r[0] == label and r[1] == streams), default=0)
ratios = {s: best("mesh, firewall unloaded", s) / max(best("prototype", s), 1e-9) for s in ("1", "4")}
print(("ok " if min(ratios.values()) >= 0.7 else "no ") + ", ".join(f"{s} stream(s): {r:.0%}" for s, r in ratios.items()))
EOF
    check soon "the firewall is back and the mesh carries u1 -> u2" 5 sh -c "nsenter --target $u1 --net --mount -- python3 -I $probe send udp 10.77.0.18 4500 | grep -q 'u2 saw'"

    # [spec:ars:req:network.mtu/test]
    echo "== network.mtu under loss: 500 Mbit/s of UDP u2 -> u3 over the lossy WAN"
    lossy() { [ "$(peer_field 2 arson-3 max_packet)" = 1414 ] 2>/dev/null; }
    check soon "MTU discovery reached 1414 over the WAN" 30 lossy
    nsenter --target "$u3" --net --mount -- "$bench" server --bind 10.77.0.34:5201 \
        >"$work/bench-server3.log" 2>&1 &
    sleep 0.5
    drops_before=$(peer_field 2 arson-3 mtu_drops)
    low_runs=0
    recovered=0
    for rep in $(seq "$reps"); do
        : >"$work/mtu-$rep.log"
        (while true; do peer_field 2 arson-3 max_packet >>"$work/mtu-$rep.log"; sleep 0.2; done) &
        sampler=$!
        out=$(in_ns "$u2" "$bench" client --to 10.77.0.34:5201 --mode udp --rate 500000000 \
            --size 1372 --duration 10 --omit 2 2>>"$work/bench-client.log") || out="{}"
        kill "$sampler" 2>/dev/null || true
        wait "$sampler" 2>/dev/null || true
        low=$(grep -cvx 1414 "$work/mtu-$rep.log" || true)
        [ "$low" = 0 ] || low_runs=$((low_runs + 1))
        ! wait_until 5 lossy || recovered=$((recovered + 1))
        say INFO "UDP run $rep: $(python3 -c "
import json,sys
r=json.loads(sys.argv[1] or '{}')
print(f\"{r.get('goodput_bps',0)/1e6:.0f} Mbit/s, loss {r.get('udp_loss_pct',float('nan')):.2f}%\")" "$out"), samples below 1414: $low of $(wc -l <"$work/mtu-$rep.log")"
    done
    drops=$(( $(peer_field 2 arson-3 mtu_drops) - drops_before ))
    say INFO "the path MTU fell $drops time(s) in $reps runs; runs with any sample below 1414: $low_runs"
    check expect "after every run the path carried 1414 bytes again within 5 s" "^$reps$" echo "$recovered"

    # [spec:ars:req:network.datagrams/test]
    echo "== black-hole detection: 500 Mbit/s of 1400-byte datagrams over the lossy WAN, $reps runs each"
    for rep in $(seq "$reps"); do
        for cfg in default mesh; do
            nsenter --target "$h3" --net --mount -- "$mtu_loss" listen 192.168.54.3:7901 "$cfg" \
                >/dev/null 2>&1 &
            listener=$!
            sleep 0.3
            in_ns "$h2" "$mtu_loss" send 192.168.54.2:7902 192.168.54.3:7901 "$cfg" 500 10 \
                >>"$work/mtu-loss.jsonl" 2>>"$work/mtu-loss.log" || true
            kill "$listener" 2>/dev/null || true
            wait "$listener" 2>/dev/null || true
        done
    done
    python3 - "$work/mtu-loss.jsonl" <<'EOF' | while read -r line; do say INFO "$line"; done
import json, sys
runs = [json.loads(l) for l in open(sys.argv[1]) if l.strip()]
for cfg in ("default", "mesh"):
    r = [x for x in runs if x["config"] == cfg]
    fell = [x for x in r if x["falls"]]
    below = sorted(x["below_ms"] for x in fell)
    ceiling = r[0]["ceiling"] if r else "?"
    times = ", ".join(f"{b / 1000:.1f} s" for b in below) or "-"
    lowest = min((x["lowest"] for x in r), default="-")
    falls = sum(x["falls"] for x in r)
    print(f"{cfg}: MTU fell {falls} time(s), in {len(fell)} of {len(r)} runs; below {ceiling} bytes for {times}; lowest {lowest}")
EOF
    check expect "with the mesh's detection, random loss never lowered the MTU" "^ok$" python3 -c "
import json
r=[json.loads(l) for l in open('$work/mtu-loss.jsonl') if l.strip()]
t=[x for x in r if x['config']=='mesh']
print('ok' if len(t) == $reps and not any(x['falls'] for x in t) else 'no')"
fi

# [spec:ars:req:network.aliases/test]
# [spec:ars:req:network.agreement+1/test]
echo "== network.aliases"
links_of() {
    python3 -c "import json,sys; print(*json.load(open(sys.argv[1]))['services']['u1']['networks']['fdb']['links'])" \
        "$work/h1/state/stacks/s1/stack.json"
}
check expect "u1 links u3 only by the name db, which h1's configuration maps to u3.arson-3" \
    "^u2.arson-2 db$" links_of
check expect "and u1 -> u3 over TCP gets through" "^u3 saw 10.77.0.2$" send 1 tcp 10.77.0.34 4500 --tag by-name
# h3's names table maps one name more, so it defines fdb differently.
stop_mesh 3
cp "$work/h3.toml" "$work/h3.toml.running"
sed -i 's/^names = { db = "u3.arson-3" }$/names = { db = "u3.arson-3", one = "u1.arson-1" }/' "$work/h3.toml"
start_mesh 3
check soon "h3 is back with one name more" 20 connected 1 arson-3
refuses_fdb() { status_line 1 arson-3 networks | grep -q "refuses fdb"; }
check soon "h1 refuses fdb with h3 once they connect" 10 refuses_fdb
check expect "and mesh status reports it, as it does other mismatches" \
    "networks   refuses fdb: the two hosts define it differently \(subnet, transport, hosts or names\); refuses spare" \
    status_line 1 arson-3 networks
# h3 writes its status on a clock of its own: wait for the write after.
h3_refuses_fdb() { peer_field 3 arson-1 refused | grep -q 'fdb.*differently'; }
check soon "h3 refuses it too" 5 h3_refuses_fdb
check expect "the refusal is logged" "network fdb is not carried between this host and arson-3" \
    cat "$work/h1/mesh.log"
check soon "h1 drops what h3 announced on fdb" 10 entry_is 1 arson-3 fdb u3.arson-3 none
check soon "h1's firewall drops the link to u3" 10 unlinked 1 10.77.0.34
check expect "and the links gate holds u1 for db again" "^ *waits for db \(u3.arson-3\) on network fdb$" gate 1
stop_mesh 3
mv "$work/h3.toml.running" "$work/h3.toml"
start_mesh 3
carries_fdb() { [ "$(peer_field 1 arson-3 carried)" = '["fdb"]' ]; }
check soon "h3 agrees again: h1 and h3 carry fdb" 20 carries_fdb
check soon "the link to u3 is back" 10 linked 1 10.77.0.34
check soon "and the links gate releases u1" 10 released 1
# A stack on fdb with a unit named db, which h1's grant would otherwise allow.
mkdir -p "$work/clash"
cat >"$work/clash/stack.toml" <<EOF
name = "clash"
[services.db]
image = "example.org/db@$digest"
networks.fdb = { serve = ["4500/tcp"] }
EOF
{
    cat "$work/h1.toml"
    printf '[stacks.grants.clash]\nvcpus = 4\nmemory = "8G"\nnetworks = ["fdb"]\n'
} >"$work/h1-clash.toml"
check expect "stack up refuses a stack on fdb with a unit named as one of fdb's names" \
    "services.db: stack clash joins network fdb, whose names table maps db to u3.arson-3; rename the unit" \
    in_ns "$h1" "$bin" --config "$work/h1-clash.toml" stack up -f "$work/clash/stack.toml"
check expect "and registers nothing" "^none$" sh -c "[ -e '$work/h1/state/stacks/clash' ] && echo some || echo none"

# [spec:ars:req:mesh.check/test]
echo "== mesh.check with a peer that does not list this host"
stop_mesh 3
cp "$work/h3.toml" "$work/h3.toml.running"
sed -i "s/^arson-1 = \".*\"$/arson-1 = \"$(id 5)\"/" "$work/h3.toml"
start_mesh 3
wait_until 10 test -e "$work/h3/state/mesh/status.json"
checked 1 fdb
check expect "h3, whose [mesh.hosts] lists another key for arson-1, refuses h1's probe" \
    "^  arson-3  neither: it refused this host: its \[mesh.hosts\] does not list this host's key" \
    pair_line 1 fdb arson-3
refusals_h1() { grep -c "refused a connection from $(id 1)" "$work/h3/mesh.log"; }
refused_h1() { [ "$(refusals_h1)" -ge "$1" ]; }
check soon "h3 refuses h1's mesh as well" 20 refused_h1 2
# h1 writes its status each second, and the last it wrote may predate h3's
# restart: wait for one that has h1 disconnected, then for h1 to be
# refused again, still disconnected.
disconnected_at_h1() { status_line 1 arson-3 | grep -qE "^arson-3 [0-9a-f]{10}: disconnected"; }
check soon "so arson-3 is disconnected at h1" 10 disconnected_at_h1
check soon "h1 dials h3 again and is refused again" 40 refused_h1 $(($(refusals_h1) + 1))
check expect "and arson-3 stays disconnected at h1" "^arson-3 [0-9a-f]{10}: disconnected" status_line 1 arson-3
stop_mesh 3
mv "$work/h3.toml.running" "$work/h3.toml"
start_mesh 3
check soon "h3 is back as it was" 20 connected 1 arson-3

echo "== cleanup"
for n in 1 2 3; do stop_mesh "$n"; done
check expect "the device goes with the mesh" "does not exist" in_ns "$h1" ip link show arsmesh0
check expect "and so does arswg0" "does not exist" in_ns "$h1" ip link show arswg0
check expect "and so does the status file" "^gone$" sh -c "[ -e '$work/h1/state/mesh/status.json' ] || echo gone"
check expect "and the control socket" "^gone$" sh -c "[ -e '$work/h1/state/mesh/control.sock' ] || echo gone"
check expect "mesh status says the mesh is not running" "the mesh is not running" arsonist 1 mesh status
check expect "and so does mesh check" "the mesh is not running" arsonist 1 mesh check fdb
check expect "but not the directory" "^10.77.0.34 $served$" entry 1 arson-3 fdb u3.arson-3

# Two more hosts that reach each other only through a relay they know by
# name. A resolver of the harness's answers for it, and each host's own
# mount namespace has a resolv.conf that names that resolver alone.
#
#   h8 arson-8 eth0 198.18.8.2 --\               /-- 198.18.9.2 eth0 h9 arson-9
#                                 inet (drops h8 <-> h9)
#   relay  198.18.0.10, relay.mesh.test --/   \-- 198.18.1.53 dns
#   u8, u9: units of h8 and h9 on arsvc0, members of relayed (any):
#           arson-8 10.80.0.128/28, arson-9 10.80.0.144/28
#
# The relay's certificates come from a CA of the harness's, which both
# hosts' relay_ca names; another CA's, for the same name; and the first
# CA's, for another name.
relay_bin=${MESH_NETNS_RELAY:-$here/../target/acc-net/iroh-relay}
# [spec:ars:req:mesh.relays+2/test]
echo "== mesh.relays: a relay found by DNS name"
if [ ! -x "$relay_bin" ]; then
    say SKIP "no iroh-relay at $relay_bin; build it with scripts/networks-acceptance-relay.sh"
else
    for n in inet relay dns h8 h9 u8 u9; do newns "$n"; done
    hosts[8]=$h8
    hosts[9]=$h9
    units[8]=$u8
    units[9]=$u9
    pair "$inet" r0 198.18.0.1/24 "$relay" eth0 198.18.0.10/24
    pair "$inet" d0 198.18.1.1/24 "$dns" eth0 198.18.1.53/24
    for n in 8 9; do
        pair "$inet" "e$n" "198.18.$n.1/24" "${hosts[n]}" eth0 "198.18.$n.2/24"
        pair "${hosts[n]}" arsvc0 172.31.0.1/30 "${units[n]}" eth0 172.31.0.2/30
        in_ns "${units[n]}" ip route add default via 172.31.0.1
    done
    in_ns "$relay" ip route add default via 198.18.0.1
    in_ns "$dns" ip route add default via 198.18.1.1
    in_ns "$h8" ip route add default via 198.18.8.1
    in_ns "$h9" ip route add default via 198.18.9.1
    in_ns "$inet" sh -c 'echo 1 >/proc/sys/net/ipv4/ip_forward'
    in_ns "$inet" nft -f - <<'EOF'
table inet harness {
  chain forward {
    type filter hook forward priority -10; policy accept;
    iifname { "e8", "e9" } oifname { "e8", "e9" } drop
  }
}
EOF
    member "$u8" 10.80.0.0/24 10.80.0.130
    member "$u9" 10.80.0.0/24 10.80.0.146
    nsenter --target "$dns" --net --mount -- python3 -I "$probe" dns 198.18.1.53 relay.mesh.test=198.18.0.10 \
        >"$work/dns.log" 2>&1 &
    dns_pid=$!
    printf 'nameserver 198.18.1.53\n' >"$work/resolv.conf"
    for n in 8 9; do in_ns "${hosts[n]}" mount --bind "$work/resolv.conf" /etc/resolv.conf; done

    pki=$work/pki
    mkdir -p "$pki"
    # ca NAME CN / leaf NAME CA DNSNAME: a root CA, and a server
    # certificate it issues for DNSNAME, as OpenBao's PKI engine would.
    ca() {
        openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$pki/$1-ca.key" \
            -out "$pki/$1-ca.pem" -days 2 -subj "/CN=$2" \
            -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign 2>/dev/null
    }
    leaf() {
        openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$pki/$1.key" \
            -out "$pki/$1.csr" -subj "/CN=$3" 2>/dev/null
        printf 'subjectAltName=DNS:%s\nbasicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=serverAuth\n' "$3" >"$pki/$1.ext"
        openssl x509 -req -in "$pki/$1.csr" -CA "$pki/$2-ca.pem" -CAkey "$pki/$2-ca.key" -CAcreateserial \
            -days 2 -extfile "$pki/$1.ext" -out "$pki/$1.crt" 2>/dev/null
    }
    ca relay "mesh relay CA"
    ca rogue "another CA"
    leaf relay relay relay.mesh.test
    leaf rogue rogue relay.mesh.test
    leaf misnamed relay other.mesh.test
    relay_pid=
    # relay_start PREFIX: the relay with PREFIX.crt and PREFIX.key.
    relay_start() {
        cat >"$work/relay.toml" <<EOF
http_bind_addr = "198.18.0.10:80"
relay_urls = ["https://relay.mesh.test/"]
enable_quic_addr_discovery = true
enable_metrics = false

[tls]
https_bind_addr = "198.18.0.10:443"
quic_bind_addr = "198.18.0.10:7842"
cert_mode = "Manual"
manual_cert_path = "$pki/$1.crt"
manual_key_path = "$pki/$1.key"
EOF
        echo "== relay with $1.crt" >>"$work/relay.log"
        nsenter --target "$relay" --net --mount -- env RUST_LOG=info "$relay_bin" \
            --config-path "$work/relay.toml" >>"$work/relay.log" 2>&1 &
        relay_pid=$!
        check soon "the relay listens, with $1.crt" 20 \
            sh -c "nsenter --target $relay --net --mount ss -Hltn 'sport = 443' | grep -q ."
    }
    relay_stop() {
        kill "$relay_pid" 2>/dev/null || true
        wait "$relay_pid" 2>/dev/null || true
    }
    relay_start relay

    for n in 8 9; do
        m=$((17 - n))
        mkdir -p "$work/h$n/state"
        printf 'state_dir = "%s"\n[stacks]\nkernel = "example.org/kernel@%s"\n[mesh]\nname = "arson-%s"\nkey_file = "%s"\n' \
            "$work/h$n/state" "$digest" "$n" "$work/h$n/mesh.key" >"$work/h$n.toml"
        arsonist "$n" mesh init >"$work/h$n/id"
    done
    for n in 8 9; do
        m=$((17 - n))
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
relays = ["https://relay.mesh.test"]
relay_ca = "$pki/relay-ca.pem"
[mesh.hosts]
arson-$m = "$(id "$m")"
[networks.relayed]
subnet = "10.80.0.0/24"
transport = "any"
hosts = { arson-8 = "10.80.0.128/28", arson-9 = "10.80.0.144/28" }
EOF
        register "$n" "\"relayed\": { \"serve\": $ports, \"links\": { \"u$m.arson-$m\": $ports } }" \
            "\"relayed\": { \"u$n\": $(held "10.80.0.$((n * 16 + 2))" "$n") }"
        nsenter --target "${units[n]}" --net --mount -- python3 -I "$probe" serve "u$n" tcp:4500 udp:4500 \
            >"$work/u$n.log" 2>&1 &
        arsonist "$n" network up >/dev/null
        arsonist "$n" stack network up >/dev/null
        start_mesh "$n"
    done
    relayed() { connected "$1" "$2" && [ "$(peer_field "$1" "$2" path)" = '"relay"' ]; }
    check soon "h8 connected to arson-9 through the relay" 60 relayed 8 arson-9
    check soon "and h9 to arson-8" 20 relayed 9 arson-8
    check expect "at the relay's URL, by its name" '^"https://relay.mesh.test/"$' peer_field 8 arson-9 remote
    for n in 8 9; do
        check expect "h$n looked the name up with the resolver its resolv.conf names" \
            "^query A relay.mesh.test from 198.18.$n.2$" grep "query A relay.mesh.test from 198.18.$n.2" "$work/dns.log"
    done
    check expect "the mesh logged the relay's connection" "connected to the relay https://relay.mesh.test/" \
        cat "$work/h8/mesh.log"
    check expect "u8 -> u9 over UDP, through the relay" "^u9 saw 10.80.0.130$" send 8 udp 10.80.0.146 4500 --timeout 3
    check expect "u9 -> u8 over TCP" "^u8 saw 10.80.0.146$" send 9 tcp 10.80.0.130 4500 --timeout 3
    checked 8 relayed
    check expect "mesh check on h8: only a relay path, which an any network may use" \
        "^  arson-9  only a relay https://relay.mesh.test/, rtt [0-9.]+ ms$" pair_line 8 relayed arson-9

    # [spec:ars:req:mesh.check/test]
    # refused PREFIX PATTERN: the relay presents PREFIX.crt; both hosts
    # lose each other and log the relay's error, which PATTERN matches,
    # until it presents relay_ca's certificate for its name again.
    refused() {
        relay_stop
        relay_start "$1"
        check soon "h8 lost arson-9, whose only path was the relay" 60 lost 8 arson-9
        check soon "h8's mesh refuses the relay's certificate" 60 grep -qE "the relay https://relay.mesh.test/: .*($2)" \
            "$work/h8/mesh.log"
        say INFO "h8: $(grep -E "the relay https://relay.mesh.test/: .*($2)" "$work/h8/mesh.log" | tail -1 | cut -c1-240)"
        check soon "and so does h9's" 30 grep -qE "the relay https://relay.mesh.test/: .*($2)" "$work/h9/mesh.log"
        checked 8 relayed
        check expect "mesh check on h8: no path, and why: the relay's certificate" \
            "^  arson-9  neither: no relay path \(https://relay.mesh.test/: .*($2).*\): are the relays reachable, and do their certificates chain to relay_ca\?$" \
            pair_line 8 relayed arson-9
        check expect "the check fails" "^exit 1$" tail -1 "$work/check-h8-relayed.txt"
        check expect "nothing gets through" "^(silent|unreachable .* code 1)$" send 8 udp 10.80.0.146 4500 --timeout 1
        relay_stop
        relay_start relay
        check soon "with relay_ca's certificate for its name back, h8 reaches arson-9 through it again" 90 relayed 8 arson-9
        check expect "and u8 -> u9 gets through" "^u9 saw 10.80.0.130$" send 8 udp 10.80.0.146 4500 --timeout 3
    }
    echo "== the relay with a certificate for its name from another CA"
    refused rogue "UnknownIssuer|unknown issuer"
    echo "== the relay with a certificate from relay_ca for another name"
    refused misnamed "NotValidForName|not valid for name"

    echo "== the relay's name with no resolver to answer for it"
    # What h8 and h9 ask of any resolver, or of a DNS-over-TLS or -HTTPS
    # one, but the relay's own HTTPS, as inet forwards it.
    in_ns "$inet" nft -f - <<'EOF'
table inet dns {
  set asked { type ipv4_addr; size 64; flags dynamic; }
  chain pre {
    type filter hook prerouting priority -300; policy accept;
    ip saddr { 198.18.8.2, 198.18.9.2 } ip daddr != 198.18.0.10 meta l4proto { tcp, udp } th dport { 53, 443, 853 } update @asked { ip daddr counter }
  }
}
EOF
    asked() { in_ns "$inet" nft -j list set inet dns asked | python3 -c '
import json, sys
for o in json.load(sys.stdin)["nftables"]:
    for e in o.get("set", {}).get("elem", []):
        e = e["elem"]
        print(e["val"], e["counter"]["packets"])'; }
    asked_resolver() { [ "$(asked | awk '$1 == "198.18.1.53" {print $2}')" -ge "$1" ] 2>/dev/null; }
    kill "$dns_pid"
    stop_mesh 8
    start_mesh 8
    # iroh's resolver keeps public ones behind the system's, for when the
    # system's fail: give it a few hundred failures to turn to them.
    check soon "with its resolver gone, h8's mesh, restarted, asks it again and again" 120 asked_resolver 300
    asked_all() { asked | tr '\n' ';'; }
    check expect "and asks no other resolver, public or not" "^198.18.1.53 [0-9]+;$" asked_all
    check expect "and has no path to arson-9" '^"disconnected"$' peer_field 8 arson-9 state
    checked 8 relayed
    for n in 8 9; do stop_mesh "$n"; done
    relay_stop
fi

echo "== kernel WireGuard on a jumbo-frame direct path (scripts/mesh-wireguard-netns-test.sh)"
"$here/mesh-wireguard-netns-test.sh" "$bin" | tee "$work/wireguard.out" || true
read -r wg_passed wg_failed < <(sed -n 's/^\([0-9]*\) passed, \([0-9]*\) failed$/\1 \2/p' "$work/wireguard.out" | tail -1) ||
    wg_passed=0 wg_failed=1
# Only a host without the module skips it whole; a check it skips within
# leaves its failures counted.
grep -q '^SKIP  the wireguard module is not loaded' "$work/wireguard.out" && wg_failed=0
passed=$((passed + ${wg_passed:-0}))
failed=$((failed + ${wg_failed:-1}))

echo "$passed passed, $failed failed"
if [ "$failed" != 0 ] || [ -n "${MESH_NETNS_LOGS:-}" ]; then
    for n in 1 2 3 8 9; do
        [ -e "$work/h$n/mesh.log" ] || continue
        echo "--- h$n mesh log"
        tail -40 "$work/h$n/mesh.log"
    done
fi
[ "$failed" = 0 ]
