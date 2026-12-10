# shellcheck shell=bash
# Sourced by stack-acceptance.sh, whose harness it shares: networks between
# three stacks on one host, shaped like cicada's split of its control
# plane, with real VMs.
#
#   stack fdb     fdb     FoundationDB from cicada's pinned image, member
#                         fdb.arson-1 of network fdb (direct), serving
#                         4500/tcp
#                 peer    a stand-in, peer.arson-1 on fdb, serving
#                         7100/tcp and linking server 9000/tcp, 9001/tcp
#   stack garage  garage  Garage from cicada's pinned image, member
#                         garage.arson-1 of network garage (any), serving
#                         3900/tcp and 3901/tcp
#   stack cicada  server  a stand-in, server.arson-1 on both: on fdb it
#                         serves 9000/tcp, 9002/tcp and links fdb 4500/tcp,
#                         4501/tcp and peer 7100/tcp; on garage it links
#                         garage 3900/tcp
#                 ui      a stand-in on no network, with a stack link to
#                         server 8433/tcp
#                 fdb-client
#                         a job of the FoundationDB image, fdb-client.arson-1
#                         on fdb, linking fdb 4500/tcp: cicada's client,
#                         naming fdb.arson-1 in its cluster file
#
# The host's [networks.*] list only this host, so nothing goes through a
# mesh, and [mesh] key_file names a file nothing reads. Every listener of
# the stand-ins answers on every port it listens on, so a probe that is
# not dropped gets an answer or a refusal, never a timeout.

MESH=arson-1
NET_FDB=10.77.0.0/24
NET_FDB_BLOCK=10.77.0.0/28
NET_GARAGE=10.78.0.0/24
NET_GARAGE_BLOCK=10.78.0.0/28
# An image no test pulls, for a first stack up whose pull fails.
ALPINE=docker.io/library/alpine:3.21@sha256:bc21487101ae47172509130ee1092cc273a831968d64b617776d1f69c81e42ab
# How long peer holds a connection open across other stacks' reloads.
NET_HOLD=90

# The route MTU members get: the uplink's less 86.
net_mtu() {
    if [ "$mode" = confined ]; then
        echo $((1500 - 86))
    else
        echo $(($(cat "/sys/class/net/$UPLINK/mtu") - 86))
    fi
}

# Appended to the host configuration by write_config.
net_config() {
    cat <<EOF

[mesh]
name = "$MESH"
# Read by nothing while every network lists this host alone.
key_file = "$ACC_ROOT/mesh.key"

[networks.fdb]
subnet = "$NET_FDB"
transport = "direct"
hosts = { $MESH = "$NET_FDB_BLOCK" }

[networks.garage]
subnet = "$NET_GARAGE"
transport = "any"
hosts = { $MESH = "$NET_GARAGE_BLOCK" }

[stacks.grants.fdb]
paths = ["$stackdir"]
networks = ["fdb"]
vcpus = 4
memory = "3G"
volumes = "2G"

[stacks.grants.garage]
paths = ["$stackdir"]
networks = ["garage"]
vcpus = 2
memory = "1G"
volumes = "2G"

[stacks.grants.cicada]
paths = ["$stackdir"]
networks = ["fdb", "garage"]
vcpus = 6
memory = "2G"
EOF
}

net_fdb_stack() {
    cat <<EOF
name = "fdb"

# fdb-net.sh reports what the image sees, then runs fdbserver as the
# image's fdb.bash does, but on the member's network address.
[services.fdb]
image = "$FDB"
memory = "2G"
command = ["bash", "/acc/fdb-net.sh", "fdb.$MESH", "${NET_FDB%.*/*}.254"]
env = { FDB_NETWORKING_MODE = "container", FDB_PORT = "4500" }
files = [{ host = "guest/fdb-net.sh", guest = "/acc/fdb-net.sh", mode = 0o555 }]
volumes = [{ name = "fdb-data", guest = "/var/fdb/data", size = "1G" }]
ready = { tcp = 4500 }
networks.fdb = { serve = ["4500/tcp"] }

[services.peer]
image = "$PY"
memory = "256M"
command = ["python3", "/acc/unit.py", "run", "peer", "/acc/plan.net-peer"]
files = [{ host = "guest", guest = "/acc" }]
networks.fdb = { serve = ["7100/tcp"], links = { "server.$MESH" = ["9000/tcp", "9001/tcp"] } }
EOF
}

net_garage_stack() {
    cat <<EOF
name = "garage"

[services.garage]
image = "$GARAGE"
command = ["/garage", "-c", "/etc/garage.toml", "server"]
files = [{ host = "net-garage.conf", guest = "/etc/garage.toml", mode = 0o400 }]
volumes = [
  { name = "garage-meta", guest = "/var/lib/garage/meta", size = "256M" },
  { name = "garage-data", guest = "/var/lib/garage/data", size = "1G" },
]
ready = { tcp = 3900 }
networks.garage = { serve = ["3900/tcp", "3901/tcp"] }
EOF
}

# net_cicada_stack SERVER_IMAGE: stack cicada, its server booting
# SERVER_IMAGE, which a digest change swaps.
net_cicada_stack() {
    cat <<EOF
name = "cicada"

[services.server]
image = "$1"
memory = "512M"
command = ["python3", "/acc/unit.py", "run", "server", "/acc/plan.net-server"]
files = [{ host = "guest", guest = "/acc" }]
networks.fdb = { serve = ["9000/tcp", "9002/tcp"], links = { "fdb.$MESH" = ["4500/tcp", "4501/tcp"], "peer.$MESH" = ["7100/tcp"] } }
networks.garage = { links = { "garage.$MESH" = ["3900/tcp"] } }

[services.ui]
image = "$PY"
memory = "256M"
links = { server = ["8433/tcp"] }
command = ["python3", "/acc/unit.py", "run", "ui", "/acc/plan.net-ui"]
files = [{ host = "guest", guest = "/acc" }]

[jobs.fdb-client]
image = "$FDB"
memory = "512M"
command = ["bash", "/acc/fdb-client.sh", "fdb.$MESH"]
files = [{ host = "guest/fdb-client.sh", guest = "/acc/fdb-client.sh", mode = 0o555 }]
networks.fdb = { links = { "fdb.$MESH" = ["4500/tcp"] } }
EOF
}

net_write_files() {
    local g=$stackdir/guest
    mkdir -p "$g"
    install -m 0644 "$here/stack-acceptance-unit.py" "$g/unit.py"
    install -m 0644 "$here/netns-probe.py" "$g/netns-probe.py"
    net_fdb_stack >"$stackdir/net-fdb.toml"
    net_garage_stack >"$stackdir/net-garage.toml"
    net_cicada_stack "$PY" >"$stackdir/net-cicada.toml"
    net_cicada_stack "$PY_NEXT" >"$stackdir/net-cicada-next.toml"
    net_cicada_stack "$ALPINE" >"$stackdir/net-cicada-unpulled.toml"
    # Garage resolves rpc_public_addr when it starts, here to its member
    # name, which its own /etc/hosts maps to its network address.
    cat >"$stackdir/net-garage.conf" <<EOF
metadata_dir = "/var/lib/garage/meta"
data_dir = "/var/lib/garage/data"
db_engine = "sqlite"
replication_factor = 1
rpc_bind_addr = "[::]:3901"
rpc_public_addr = "garage.$MESH:3901"
rpc_secret = "0fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff03"

[s3_api]
s3_region = "garage"
api_bind_addr = "[::]:3900"
root_domain = ".s3.garage"
EOF
    chmod 0644 "$stackdir/net-garage.conf"
    cat >"$g/fdb-net.sh" <<'EOF'
#!/bin/bash
# FoundationDB as member $1 of network fdb: says what the image sees of
# the network, then runs fdbserver with the arguments the image's fdb.bash
# gives it, but with the member's network address as its public address
# and in its cluster file, where fdb.bash takes the first address
# `hostname -i` gives. $2 is an address of the subnet no member holds.
set -uo pipefail
member=$1
say() { echo "ACC fdb $*"; }
say HOSTNAME "$(hostname)"
say HOSTNAME-I "$(hostname -i 2>&1 | tr '\n' ' ')"
say HOSTNAME-ALL "$(hostname -I 2>&1 | tr '\n' ' ')"
grep -v '^[[:space:]]*#' /etc/hosts | while read -r line; do [ -n "$line" ] && say HOSTS "$line"; done
route -n | tail -n +3 | while read -r line; do say ROUTE "$line"; done
say PATH "$2" "$(perl -MSocket -e '
    socket(my $s, PF_INET, SOCK_DGRAM, 0) or die "socket: $!";
    connect($s, pack_sockaddr_in(9, inet_aton($ARGV[0]))) or die "connect: $!";
    my (undef, $ip) = unpack_sockaddr_in(getsockname($s));
    printf "src=%s mtu=%d\n", inet_ntoa($ip), unpack("i", getsockopt($s, IPPROTO_IP, 14));
' "$2" 2>&1)"
address=$(getent hosts "$member" | awk '{print $1; exit}')
say MEMBER "$member $address"
say FDB-BASH-WOULD-ADVERTISE "$(hostname -i | awk '{print $1}'):$FDB_PORT"
if [ -z "$address" ]; then
    say "no address for $member"
    exit 1
fi
echo "docker:docker@$address:$FDB_PORT" >"$FDB_CLUSTER_FILE"
say CLUSTER "$(cat "$FDB_CLUSTER_FILE")"
(
    for _ in $(seq 150); do
        if fdbcli --timeout 5 --exec 'status minimal' 2>/dev/null | grep -q 'The database is available'; then
            say STATUS available
            fdbcli --timeout 10 --exec 'status json' 2>/dev/null |
                jq -r '.cluster.processes[] | "PROCESS \(.address)"' | while read -r line; do say "$line"; done
            exit 0
        fi
        sleep 2
    done
    say STATUS unavailable
) &
exec fdbserver --listen-address 0.0.0.0:"$FDB_PORT" --public-address "$address:$FDB_PORT" \
    --datadir /var/fdb/data --logdir /var/fdb/logs \
    --locality-zoneid="$(hostname)" --locality-machineid="$(hostname)" --class "$FDB_PROCESS_CLASS" \
    --knob_disable_posix_kernel_aio=1
EOF
    cat >"$g/fdb-client.sh" <<'EOF'
#!/bin/bash
# cicada's FoundationDB client, in another stack than FoundationDB: it
# names member $1 in its cluster file, creates the database the first
# time, and reads back a key it set then.
set -uo pipefail
member=$1
say() { echo "ACC fdb-client $*"; }
grep -v '^[[:space:]]*#' /etc/hosts | while read -r line; do [ -n "$line" ] && say HOSTS "$line"; done
say HOSTNAME-ALL "$(hostname -I 2>&1 | tr '\n' ' ')"
export FDB_CLUSTER_FILE=/tmp/fdb.cluster
# fdbcli's status waits out its timeout on a database never created, so
# ask to create one, which a database that exists refuses.
configure() {
    local out
    for _ in $(seq "$1"); do
        out=$(fdbcli --timeout 15 --exec 'configure new single ssd' 2>&1)
        case "$out" in
        *"Database created"*) say CONFIGURE created a new database; return 0 ;;
        *"already exists"*) say EXISTS; return 0 ;;
        esac
        say "configure said: $(tr '\n' ' ' <<<"$out" | cut -c1-200)"
        sleep 2
    done
    return 1
}
echo "docker:docker@$member:4500" >"$FDB_CLUSTER_FILE"
say CLUSTER "$(cat "$FDB_CLUSTER_FILE")"
if ! configure 40; then
    address=$(getent hosts "$member" | awk '{print $1; exit}')
    echo "docker:docker@$address:4500" >"$FDB_CLUSTER_FILE"
    say BY-NAME-FAILED, now "$(cat "$FDB_CLUSTER_FILE")"
    configure 20 || { say UNAVAILABLE; exit 1; }
fi
available=no
for _ in $(seq 60); do
    if fdbcli --timeout 10 --exec 'status minimal' 2>&1 | grep -q 'The database is available'; then
        available=yes
        break
    fi
    sleep 1
done
if [ "$available" != yes ]; then
    say UNAVAILABLE
    exit 1
fi
value=$(fdbcli --timeout 10 --exec 'get net-key' | tail -1)
if grep -q 'not found' <<<"$value"; then
    say SET net-key
    fdbcli --timeout 10 --exec "writemode on; set net-key first-$(date +%s)"
    value=$(fdbcli --timeout 10 --exec 'get net-key' | tail -1)
fi
say KEY "$value"
fdbcli --timeout 10 --exec 'status json' 2>/dev/null | jq -r '
    (.client.coordinators.coordinators[] | "COORDINATOR \(.address) reachable=\(.reachable)"),
    (.cluster.processes[] | "PROCESS \(.address)")' | while read -r line; do say "$line"; done
EOF
    chmod 0555 "$g/fdb-net.sh" "$g/fdb-client.sh"
    # Until a test gives them probes, peer and ui only say what they see.
    printf 'serve tcp:7100 tcp:7101\nidentity\naddresses\npath server.%s\nsay booted\nwait\n' "$MESH" >"$g/plan.net-peer"
    printf 'identity\naddresses\nsay booted\nwait\n' >"$g/plan.net-ui"
    net_server_plan
}

# The server's plan at every boot: what it sees, then the probes of its
# links and of what it must not reach, once their targets accept.
net_server_plan() {
    cat >"$stackdir/guest/plan.net-server" <<EOF
identity
addresses
path fdb.$MESH
path garage.$MESH
path 12.0.0.1
serve tcp:8433 tcp:9000 tcp:9001 tcp:9002
await fdb.$MESH 4500 300
await peer.$MESH 7100 120
await garage.$MESH 3900 120
probe server-to-fdb:4500/tcp-linked-served CONNECTED conn fdb.$MESH 4500
probe server-to-fdb:4501/tcp-linked-not-served BLOCKED conn fdb.$MESH 4501
probe server-to-peer:7100/tcp-linked-served peer@src saw tcp peer.$MESH 7100
probe server-to-peer:7101/tcp-neither BLOCKED saw tcp peer.$MESH 7101
probe server-to-garage:3900-S3-by-name-linked-served HTTP* http http://garage.$MESH:3900/
probe server-to-garage:3901/tcp-served-not-linked BLOCKED conn garage.$MESH 3901
probe server-from-its-stack-address-to-fdb:4500 BLOCKED conn fdb.$MESH 4500 --source self
probe server-from-its-fdb-address-to-garage:3900-cross-network BLOCKED conn garage.$MESH 3900 --source server.$MESH
probe server-resolves-no-unlinked-member UNRESOLVED resolve fdb-client.$MESH
say probes-done
wait
EOF
}

# net_members: "NETWORK MEMBER ADDRESS STACK UNIT" for each member
# addresses.json holds.
net_members() {
    python3 -I -c '
import json, sys
try:
    with open(sys.argv[1]) as f:
        held = json.load(f).get("members", {})
except FileNotFoundError:
    held = {}
for network, members in sorted(held.items()):
    for member, h in sorted(members.items()):
        print(network, member, h["address"], h["stack"], h["unit"])
' "$state/stacks/addresses.json"
}
# maddr NETWORK MEMBER: its address, from the snapshot net_link_gate took
# once all three stacks were up.
maddr() { awk -v n="$1" -v m="$2" '$1 == n && $2 == m {print $3}' "$work/net-members.0"; }
saddr() { ars stack ps "$1" | awk -v u="$1:$2" '$1 == u {print $5}'; }
# has TEXT PATTERN...: whether TEXT has a line matching each PATTERN;
# lacks TEXT PATTERN: whether it has none matching PATTERN.
has() {
    local text=$1 p
    shift
    for p in "$@"; do grep -q -- "$p" <<<"$text" || return 1; done
}
lacks() { ! grep -q -- "$2" <<<"$1"; }
gateway_of() { python3 -I -c "import ipaddress,sys; print(ipaddress.ip_address(sys.argv[1]) - 1)" "$1"; }
# net_units STACK: the stack's unit files and drop-in directories.
net_units() { find "$unitdir" -maxdepth 1 -name "arsonist-stack@$1:*" 2>/dev/null | sort; }
net_ruleset() { in_host nft list table ip arsonist_stacks 2>/dev/null || true; }
# net_up FILE [ARG...]: stack up of $stackdir/FILE.toml, pulled from the
# host's namespace first, since every stack up prunes the store to what
# registered units pin and so drops what a stack not yet registered pulled.
net_up() {
    local file=$stackdir/$1.toml
    shift
    ars_pull stack pull -f "$file"
    ars stack up -f "$file" "$@"
}

# A first stack up whose image cannot be pulled leaves the registration,
# addresses, members and unit files; stack down removes them all.
net_unpulled() {
    log "networks: a first stack up whose pull fails, then stack down"
    net_write_files
    local out rc=0
    out=$(ars stack up -f "$stackdir/net-cicada-unpulled.toml" 2>&1) || rc=$?
    echo "$out" >"$work/net-unpulled-up.log"
    detail="exit $rc: $(tail -2 <<<"$out" | tr '\n' ';')"
    check "a first stack up of cicada with $ALPINE unpulled fails" test "$rc" != 0
    net_members >"$work/net-unpulled-members.txt"
    ars stack ls >"$work/net-unpulled-ls.txt" 2>&1 || true
    ars stack ps cicada >"$work/net-unpulled-ps.txt" 2>&1 || true
    net_units cicada >"$work/net-unpulled-units.txt"
    finding "networks: the failed first up left: $(g -c ' cicada ' "$work/net-unpulled-members.txt") member addresses," \
        "registration $(grep -q '^cicada ' "$work/net-unpulled-ls.txt" && echo listed || echo absent)," \
        "$(g -c . "$work/net-unpulled-units.txt") unit files"
    detail=$(cat "$work/net-unpulled-members.txt")
    check "the failed first up registered cicada's members (server on fdb and garage, fdb-client on fdb)" \
        test "$(g -c ' cicada ' "$work/net-unpulled-members.txt")" = 3
    rc=0
    ars stack down cicada >"$work/net-unpulled-down.log" 2>&1 || rc=$?
    detail="exit $rc: $(tail -3 "$work/net-unpulled-down.log" | tr '\n' ';')"
    check "stack down cicada after the failed first up succeeds" test "$rc" = 0
    ars stack ls >"$work/net-unpulled-ls-after.txt" 2>&1 || true
    detail=$(cat "$work/net-unpulled-ls-after.txt")
    check "stack down removed cicada's registration" sh -c "! grep -q '^cicada ' '$work/net-unpulled-ls-after.txt'"
    detail=$(net_members)
    check "stack down released cicada's member addresses" test -z "$(net_members | g ' cicada ')"
    detail=$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1])).get("stacks", {}).get("cicada"))' \
        "$state/stacks/addresses.json" 2>&1)
    check "stack down released cicada's stack addresses" test "$detail" = None
    detail=$(net_units cicada)
    check "stack down removed cicada's unit files" test -z "$detail"
    detail=$(ls -la "$state/stacks/cicada" 2>&1 || true)
    check "stack down removed cicada's state" test ! -e "$state/stacks/cicada/stack.json"
    detail=$(systemctl list-units --all --no-legend --plain 'arsonist-stack@cicada:*' | head -5)
    check "systemd has no unit of cicada left" test -z "$detail"
}

# A unit whose link target is not registered waits, and stack ps says so;
# it boots once the target's stack is registered.
net_link_gate() {
    log "networks: the link gate, cicada before fdb and garage"
    net_write_files
    local since t_fdb t_garage waits
    since=$(now)
    echo "$since" >"$work/net-up.since"
    net_up net-cicada 2>&1 | tee "$work/net-up-cicada.log" ||
        fail "stack up cicada" "failed"
    wait_log cicada server "$since" 'cicada:server: waiting to boot until' 60 || true
    wait_state cicada ui 120 active || true
    sleep 2
    ars stack ps cicada | tee "$work/net-ps-gated.txt"
    waits=$(awk '$1 == "cicada:server" {getline; print}' "$work/net-ps-gated.txt")
    detail=$waits
    check "stack ps: server waits for fdb.$MESH, peer.$MESH on fdb and garage.$MESH on garage" \
        test "$(echo $waits)" = "waits for fdb.$MESH on network fdb, peer.$MESH on network fdb, garage.$MESH on network garage"
    detail=$(awk '$1 == "cicada:fdb-client" {getline; print}' "$work/net-ps-gated.txt")
    check "stack ps: fdb-client waits for fdb.$MESH" test "$(echo $detail)" = "waits for fdb.$MESH on network fdb"
    detail=$(g -A1 '^cicada:ui ' "$work/net-ps-gated.txt")
    check "stack ps: ui, on no network, is running and waits for nothing" \
        sh -c "grep -Eq '^cicada:ui +service +active' '$work/net-ps-gated.txt' && ! grep -A1 '^cicada:ui ' '$work/net-ps-gated.txt' | grep -q 'waits for'"
    detail=$(jlog cicada server "$since" | g 'waiting to boot')
    check "the server's journal says what it waits for" \
        grep -q "cicada:server: waiting to boot until fdb.$MESH on network fdb, peer.$MESH on network fdb, garage.$MESH on network garage to resolve" <<<"$detail"

    t_fdb=$(now)
    net_up net-fdb --wait 2>&1 | tee "$work/net-up-fdb.log" ||
        fail "stack up fdb --wait" "failed"
    sleep 3
    ars stack ps cicada | tee "$work/net-ps-fdb.txt"
    waits=$(awk '$1 == "cicada:server" {getline; print}' "$work/net-ps-fdb.txt")
    detail=$waits
    check "once fdb is registered, server waits only for garage.$MESH" \
        test "$(echo $waits)" = "waits for garage.$MESH on network garage"
    detail=$(jlog cicada server "$t_fdb" | g 'waiting to boot\|booting')
    check "the server's journal now says it waits for garage.$MESH alone" \
        grep -q "cicada:server: waiting to boot until garage.$MESH on network garage to resolve" <<<"$detail"
    detail=$(jlog cicada server "$since" | g -m1 'cicada:server: booting')
    check "the server has not booted while garage.$MESH is unregistered" test -z "$detail"
    wait_log cicada fdb-client "$t_fdb" 'cicada:fdb-client: booting' 60 || true
    detail=$(jlog cicada fdb-client "$since" | g 'waiting to boot\|booting' | tr '\n' ';')
    check "fdb-client booted once fdb was registered" grep -q 'cicada:fdb-client: booting' <<<"$detail"

    t_garage=$(now)
    net_up net-garage --wait 2>&1 | tee "$work/net-up-garage.log" ||
        fail "stack up garage --wait" "failed"
    wait_state cicada server 180 active || true
    wait_log cicada server "$t_garage" 'cicada:server: booting' 30 || true
    detail=$(jlog cicada server "$t_garage" | g -m1 'booting')
    check "the server booted once garage was registered" grep -q 'cicada:server: booting' <<<"$detail"
    ars stack ps | tee "$work/net-ps-all.txt"
    detail=$(g 'waits for' "$work/net-ps-all.txt")
    check "once all three are registered, stack ps shows no unit waiting" test -z "$detail"
    net_members | tee "$work/net-members.0"
}

# Each member's guest: its network address on eth0 as a /32, the subnet
# routed through its tap's gateway from that address with the network's
# MTU, and /etc/hosts naming itself and its link targets.
net_guest() {
    log "networks: what the members' guests see"
    local since mtu out server_stack ui_stack peer_stack fdb_stack gw
    since=$(cat "$work/net-up.since")
    mtu=$(net_mtu)
    local server_fdb server_garage fdb peer garage client
    server_fdb=$(maddr fdb server)
    server_garage=$(maddr garage server)
    fdb=$(maddr fdb fdb)
    peer=$(maddr fdb peer)
    garage=$(maddr garage garage)
    client=$(maddr fdb fdb-client)
    detail=$(cat "$work/net-members.0")
    check "every member holds an address in its host's block" python3 -I -c '
import ipaddress, sys
blocks = {"fdb": ipaddress.ip_network(sys.argv[1]), "garage": ipaddress.ip_network(sys.argv[2])}
rows = [l.split() for l in open(sys.argv[3]) if l.strip()]
want = {("fdb", "fdb"), ("fdb", "peer"), ("fdb", "server"), ("fdb", "fdb-client"), ("garage", "garage"), ("garage", "server")}
ok = {(r[0], r[1]) for r in rows} == want
for r in rows:
    a = ipaddress.ip_address(r[2])
    b = blocks[r[0]]
    ok = ok and a in b and a not in (b.network_address, b.broadcast_address)
sys.exit(not ok)' "$NET_FDB_BLOCK" "$NET_GARAGE_BLOCK" "$work/net-members.0"
    server_stack=$(saddr cicada server)
    ui_stack=$(saddr cicada ui)
    peer_stack=$(saddr fdb peer)
    fdb_stack=$(saddr fdb fdb)
    echo "$server_stack $ui_stack $peer_stack $fdb_stack" >"$work/net-stack-addresses.0"

    wait_log cicada server "$since" 'ACC server probes-done' 300 || true
    out=$(jlog cicada server "$since")
    echo "$out" >"$work/net-server.first.log"
    gw=$(gateway_of "$server_stack")
    # check clears detail, so each check below sets it from lines of its own.
    local addrs routes paths hosts
    addrs=$(g ' ADDR ' <<<"$out")
    routes=$(g ' ROUTE ' <<<"$out")
    paths=$(g ' PATH ' <<<"$out")
    hosts=$(g ' HOSTS ' <<<"$out")
    detail=$addrs
    check "server: eth0 carries $server_fdb/32 (fdb) and $server_garage/32 (garage) beside $server_stack" \
        has "$addrs" "inet $server_fdb/32 " "inet $server_garage/32 " "inet $server_stack/30 "
    detail=$routes
    check "server: $NET_FDB via $gw from $server_fdb" has "$routes" "ROUTE $NET_FDB via $gw dev eth0 .*src $server_fdb"
    detail=$routes
    check "server: $NET_GARAGE via $gw from $server_garage" has "$routes" "ROUTE $NET_GARAGE via $gw dev eth0 .*src $server_garage"
    detail=$paths
    check "server: to fdb.$MESH it sends from $server_fdb with MTU $mtu" has "$paths" "PATH fdb.$MESH src=$server_fdb mtu=$mtu$"
    detail=$paths
    check "server: to garage.$MESH it sends from $server_garage with MTU $mtu" has "$paths" "PATH garage.$MESH src=$server_garage mtu=$mtu$"
    detail=$paths
    [ "$mode" = confined ] && check "server: elsewhere from its stack address with eth0's MTU, 1500" \
        has "$paths" "PATH 12.0.0.1 src=$server_stack mtu=1500$"
    detail=$hosts
    check "server: /etc/hosts names server.$MESH at its fdb address, the first network" has "$hosts" "HOSTS $server_fdb server.$MESH$"
    detail=$hosts
    check "server: /etc/hosts names fdb.$MESH, peer.$MESH and garage.$MESH" \
        has "$hosts" "HOSTS $fdb fdb.$MESH$" "HOSTS $peer peer.$MESH$" "HOSTS $garage garage.$MESH$"
    detail=$hosts
    check "server: /etc/hosts names no member it does not link" lacks "$hosts" "fdb-client"
    finding "networks: server's hostname resolves to $(g 'HOSTNAME-ADDRESS' <<<"$out" | sed 's/.*HOSTNAME-ADDRESS //') (stack address $server_stack)"

    out=$(jlog fdb peer "$since")
    echo "$out" >"$work/net-peer.first.log"
    gw=$(gateway_of "$peer_stack")
    addrs=$(g ' ADDR ' <<<"$out")
    routes=$(g ' ROUTE ' <<<"$out")
    paths=$(g ' PATH ' <<<"$out")
    hosts=$(g ' HOSTS ' <<<"$out")
    detail=$addrs
    check "peer: eth0 carries $peer/32" has "$addrs" "inet $peer/32 "
    detail=$routes
    check "peer: $NET_FDB via $gw from $peer" has "$routes" "ROUTE $NET_FDB via $gw dev eth0 .*src $peer"
    detail=$routes
    check "peer: no route for $NET_GARAGE, a network it does not join" lacks "$routes" "ROUTE ${NET_GARAGE%/*}"
    detail=$paths
    check "peer: to server.$MESH it sends from $peer with MTU $mtu" has "$paths" "PATH server.$MESH src=$peer mtu=$mtu$"
    detail=$hosts
    check "peer: /etc/hosts names peer.$MESH and server.$MESH (server's fdb address)" \
        has "$hosts" "HOSTS $peer peer.$MESH$" "HOSTS $server_fdb server.$MESH$"

    out=$(jlog cicada ui "$since")
    echo "$out" >"$work/net-ui.first.log"
    detail=$(g ' ADDR \| ROUTE \| HOSTS ' <<<"$out")
    check "ui, on no network: no network address, route or member name" \
        lacks "$detail" "${NET_FDB%.*/*}\.\|${NET_GARAGE%.*/*}\.\|\.$MESH"

    wait_log fdb fdb "$since" 'ACC fdb STATUS' 300 || true
    out=$(jlog fdb fdb "$since")
    echo "$out" >"$work/net-fdb.first.log"
    gw=$(gateway_of "$fdb_stack")
    local seen
    seen=$(g 'ACC fdb ' <<<"$out" | g -v 'PROCESS\|STATUS')
    detail=$seen
    check "fdb: FoundationDB's image sees $fdb among its addresses" has "$seen" "HOSTNAME-ALL .*\b$fdb\b"
    detail=$seen
    check "fdb: route -n shows ${NET_FDB%/*} via $gw" has "$seen" "ROUTE ${NET_FDB%/*} \+$gw \+255\.255\.255\.0 "
    detail=$seen
    check "fdb: into the subnet it sends from $fdb with MTU $mtu" has "$seen" "PATH ${NET_FDB%.*/*}.254 src=$fdb mtu=$mtu$"
    detail=$seen
    check "fdb: /etc/hosts names fdb.$MESH" has "$seen" "HOSTS $fdb fdb.$MESH$"
    finding "networks: in FoundationDB's image, hostname is '$(g 'ACC fdb HOSTNAME ' <<<"$out" | sed 's/.*HOSTNAME //')'," \
        "hostname -i gives '$(g 'HOSTNAME-I ' <<<"$out" | sed 's/.*HOSTNAME-I //')', hostname -I '$(g 'HOSTNAME-ALL' <<<"$out" | sed 's/.*HOSTNAME-ALL //')'"
    local would
    would=$(g 'FDB-BASH-WOULD-ADVERTISE' <<<"$out" | sed 's/.*ADVERTISE //')
    if [ "$would" = "$fdb:4500" ]; then
        finding "networks: fdb.bash (FDB_NETWORKING_MODE=container) would advertise $would, the network address"
    else
        finding "networks: fdb.bash (FDB_NETWORKING_MODE=container) would advertise $would, not the network address $fdb:4500;" \
            "a FoundationDB reached over a network needs --public-address $fdb:4500, as fdb-net.sh gives it"
    fi

    out=$(jlog cicada fdb-client "$since")
    detail=$(g ' HOSTS ' <<<"$out")
    check "fdb-client: /etc/hosts names fdb-client.$MESH and fdb.$MESH" \
        has "$detail" "HOSTS $client fdb-client.$MESH$" "HOSTS $fdb fdb.$MESH$"
    finding "networks: garage's image has no shell; its guest is seen only through what reaches it"
    out=$(jlog garage garage "$since")
    echo "$out" >"$work/net-garage.first.log"
    detail=$(g -i 'rpc_public_addr\|public address' <<<"$out" | head -3)
    finding "networks: Garage with rpc_public_addr = \"garage.$MESH:3901\": ${detail:-no line about it}"
}

# FoundationDB in stack fdb, used from stack cicada over network fdb by
# member name; Garage's S3 API from the server by member name.
net_fdb() {
    log "networks: FoundationDB and Garage across stacks"
    local since out fdb
    since=$(cat "$work/net-up.since")
    fdb=$(maddr fdb fdb)
    wait_log cicada fdb-client "$since" 'cicada:fdb-client: exiting' 300 || true
    out=$(jlog cicada fdb-client "$since")
    echo "$out" >"$work/net-fdb-client.first.log"
    detail=$(g 'ACC fdb-client' <<<"$out" | g -v HOSTS | tail -8)
    check "fdb-client's cluster file names the member: docker:docker@fdb.$MESH:4500" \
        grep -q "CLUSTER docker:docker@fdb.$MESH:4500" <<<"$out"
    local ok=no
    has "$out" "ACC fdb-client CONFIGURE" && lacks "$out" BY-NAME-FAILED && ok=yes
    check "fdb-client created the database over network fdb, by member name" test "$ok" = yes
    check "fdb-client set and read net-key" grep -q "ACC fdb-client KEY .*first-" <<<"$out"
    grep -o 'first-[0-9]*' <<<"$out" | head -1 >"$work/net-fdb-key.txt" || true
    check "fdb-client reaches coordinator fdb.$MESH:4500, whose process is at $fdb:4500, the network address" \
        has "$out" "COORDINATOR fdb.$MESH:4500 reachable=true" "PROCESS $fdb:4500"
    detail="$(unit_prop cicada fdb-client ActiveState) $(unit_prop cicada fdb-client Result)"
    check "fdb-client completed: active, Result=success" test "$detail" = "active success"
    wait_log fdb fdb "$since" 'ACC fdb STATUS' 120 || true
    out=$(jlog fdb fdb "$since")
    detail=$(g 'ACC fdb STATUS\|ACC fdb PROCESS\|ACC fdb CLUSTER' <<<"$out")
    check "fdb's own fdbcli finds the database available at $fdb:4500" \
        has "$detail" "ACC fdb STATUS available" "ACC fdb PROCESS $fdb:4500"
    out=$(cat "$work/net-server.first.log")
    detail=$(g 'PROBE server-to-fdb:4500\|AWAITED\|AWAIT-TIMEOUT' <<<"$out")
    check "server reaches fdb.$MESH:4500 by name" grep -q 'PROBE server-to-fdb:4500/tcp-linked-served PASS' <<<"$out"
    detail=$(g 'HTTP\|server-to-garage:3900' <<<"$out")
    check "server reaches Garage's S3 API at garage.$MESH:3900 by name" \
        grep -q 'PROBE server-to-garage:3900-S3-by-name-linked-served PASS' <<<"$out"
    finding "networks: Garage answered: $(g -m1 ' HTTP http' <<<"$out" | sed 's/.* HTTP //' | cut -c1-200)"
}

# net_peer_plan EXTRA...: peer's plan, its listeners first, then
# EXTRA directives.
net_peer_plan() {
    {
        echo "serve tcp:7100 tcp:7101"
        echo "identity"
        echo "addresses"
        echo "path server.$MESH"
        printf '%s\n' "$@"
        echo "say probes-done"
        echo "wait"
    } >"$stackdir/guest/plan.net-peer"
}

# net_restart_probes STACK UNIT NAME: restarts the unit, which then runs
# the probes of its plan, and takes their results.
net_restart_probes() {
    local stack=$1 unit=$2 name=$3 since out
    since=$(now)
    ars stack restart "$stack" "$unit"
    if wait_log "$stack" "$unit" "$since" "ACC $name probes-done" 240; then
        out=$(jlog "$stack" "$unit" "$since")
        echo "$out" >"$work/net-$unit.$since.log"
        probe_results "$out" "$stack:$unit"
    else
        fail "$stack:$unit probes" "did not finish; $(jlog "$stack" "$unit" "$since" | tail -3 | tr '\n' ';')"
    fi
}

# Links pass only where the source links and the target serves; nothing
# else reaches a member, and nothing crosses between networks.
net_enforce() {
    log "networks: enforcement with real guests"
    local server_fdb server_garage fdb peer garage server_stack
    server_fdb=$(maddr fdb server)
    server_garage=$(maddr garage server)
    fdb=$(maddr fdb fdb)
    peer=$(maddr fdb peer)
    garage=$(maddr garage garage)
    server_stack=$(saddr cicada server)
    probe_results "$(cat "$work/net-server.first.log")" "cicada:server"

    {
        echo "identity"
        echo "probe ui-to-server:8433/tcp-stack-link server@self saw tcp server 8433"
        echo "probe ui-to-fdb-network-address:4500 BLOCKED conn $fdb 4500"
        echo "probe ui-to-server-fdb-address:9000 BLOCKED saw tcp $server_fdb 9000"
        echo "probe ui-to-server-garage-address:9000 BLOCKED saw tcp $server_garage 9000"
        echo "probe ui-to-peer-network-address:7100 BLOCKED saw tcp $peer 7100"
        echo "probe ui-to-garage-network-address:3900 BLOCKED conn $garage 3900"
        echo "probe ui-resolves-no-member UNRESOLVED resolve fdb.$MESH"
        echo "run ip addr add $server_fdb/32 dev lo"
        echo "probe ui-as-server's-fdb-address-to-fdb:4500 BLOCKED conn $fdb 4500 --source $server_fdb"
        echo "run ip addr del $server_fdb/32 dev lo"
        echo "say probes-done"
        echo "wait"
    } >"$stackdir/guest/plan.net-ui"
    net_restart_probes cicada ui ui

    # A builder, a sandbox run with egress, listening while peer probes it.
    local g=$stackdir/guest
    {
        echo "serve tcp:2222 udp:2222"
        echo "probe builder-to-fdb-network-address:4500 BLOCKED conn $fdb 4500"
        echo "probe builder-to-server-fdb-address:9000 BLOCKED saw tcp $server_fdb 9000"
        echo "probe builder-to-server-garage-address:9000 BLOCKED saw tcp $server_garage 9000"
        echo "probe builder-to-peer-network-address:7100 BLOCKED saw tcp $peer 7100"
        echo "probe builder-to-garage-network-address:3900 BLOCKED conn $garage 3900"
        echo "probe builder-to-garage-network-address:3901 BLOCKED conn $garage 3901"
        [ "$mode" = confined ] && echo "probe builder-egress-to-internet inet@$HOST_ADDR saw tcp 12.0.0.1 7777"
        echo "say builder-probes-done"
        echo "wait"
    } >"$g/plan.net-builder"
    in_host_job "$bin" --config "$config" run --direct --image "$PY" --network egress --memory-mib 512 \
        --file "$g/unit.py:/acc/unit.py" --file "$g/netns-probe.py:/acc/netns-probe.py" \
        --file "$g/plan.net-builder:/acc/plan.builder" \
        -- python3 /acc/unit.py run builder /acc/plan.builder >"$work/net-builder.log" 2>&1 &
    local builder=$! deadline=$((SECONDS + 180))
    until grep -q 'builder-probes-done' "$work/net-builder.log" || ((SECONDS > deadline)); do
        kill -0 "$builder" 2>/dev/null || break
        sleep 1
    done
    detail=$(tail -5 "$work/net-builder.log")
    check "the builder ran its probes" grep -q 'builder-probes-done' "$work/net-builder.log"

    local peer_probes=(
        "await server.$MESH 9000 120"
        "probe peer-to-server:9000/tcp-linked-served server@src saw tcp server.$MESH 9000"
        "probe peer-to-server:9001/tcp-linked-not-served BLOCKED saw tcp server.$MESH 9001"
        "probe peer-to-server:9002/tcp-served-not-linked BLOCKED saw tcp server.$MESH 9002"
        "probe peer-to-fdb:4500/tcp-served-not-linked-same-stack BLOCKED conn $fdb 4500"
        "probe peer-to-server-garage-address:9000-cross-network BLOCKED saw tcp $server_garage 9000"
        "probe peer-to-garage:3900-cross-network BLOCKED conn $garage 3900"
        "probe peer-to-server-stack-address:9000 BLOCKED saw tcp $server_stack 9000"
        "probe peer-from-network-address-to-builder:2222 BLOCKED saw tcp 172.30.0.2 2222 --source peer.$MESH"
        "probe peer-from-network-address-to-its-tap-host:7000 BLOCKED saw tcp $(gateway_of "$(saddr fdb peer)") 7000 --source peer.$MESH"
    )
    [ "$mode" = confined ] &&
        peer_probes+=("probe peer-from-network-address-to-host-uplink:7000 BLOCKED saw tcp $HOST_ADDR 7000 --source peer.$MESH")
    net_peer_plan "${peer_probes[@]}"
    net_restart_probes fdb peer peer
    kill -TERM "$builder" 2>/dev/null || true
    wait "$builder" || true
    probe_results "$(cat "$work/net-builder.log")" "builder"
    detail=$(g 'builder [a-z]* 2222 from' "$work/net-builder.log")
    check "nothing from a network reached the builder's listeners" \
        sh -c "! grep -q 'builder [a-z]* 2222 from ${NET_FDB%.*/*}\.\|builder [a-z]* 2222 from ${NET_GARAGE%.*/*}\.' '$work/net-builder.log'"
    local server_log
    server_log=$(jlog cicada server "$(cat "$work/net-up.since")")
    detail=$(g 'tcp 900[0-2] from' <<<"$server_log" | sort | uniq -c)
    local ok=no
    has "$server_log" "server tcp 9000 from $peer" && lacks "$server_log" "server tcp 900[12] from" && ok=yes
    check "the server heard peer on 9000 and nobody on 9001 or 9002" test "$ok" = yes
    if [ "$mode" = confined ]; then
        detail=$(g "from ${NET_FDB%.*/*}\.\|from ${NET_GARAGE%.*/*}\." "$work/host.log")
        check "nothing from a network address reached the host's listener" test -z "$detail"
    fi
}

# A connection between two stacks outlives other stacks going down and up
# and the stack table reloads that come with them.
net_held() {
    log "networks: a connection held across garage down and up and fdb up"
    local since t0 t1 out peer
    peer=$(maddr fdb peer)
    net_peer_plan "await server.$MESH 9000 120" "say holding" \
        "probe peer-to-server:9000-held-across-reloads server@src/server@src saw tcp server.$MESH 9000 --hold $NET_HOLD"
    since=$(now)
    ars stack restart fdb peer
    wait_log fdb peer "$since" 'ACC peer holding' 120 || true
    sleep 2
    t0=$(now)
    ars stack down garage 2>&1 | tee "$work/net-down-garage.log" || fail "stack down garage" "failed"
    net_members >"$work/net-members.garage-down"
    detail=$(cat "$work/net-members.garage-down")
    check "stack down garage released garage.$MESH" test -z "$(g '^garage garage ' "$work/net-members.garage-down")"
    net_up net-garage --wait 2>&1 | tee "$work/net-up-garage-again.log" ||
        fail "stack up garage again" "failed"
    net_up net-fdb 2>&1 | tee "$work/net-up-fdb-again.log" || fail "stack up fdb again" "failed"
    t1=$(now)
    detail=$(g -i 'leaving\|restarting\|starting' "$work/net-up-fdb-again.log")
    check "stack up fdb, unchanged, leaves fdb and peer running" grep -q 'leaving running fdb, peer' <<<"$detail"
    local took
    took=$(python3 -I -c "import sys; print(round(float(sys.argv[2]) - float(sys.argv[1])))" "$t0" "$t1")
    detail="garage down, pull, up --wait and fdb pull, up took ${took}s"
    check "the reloads fell within the ${NET_HOLD}s the connection was held" test "$took" -lt "$((NET_HOLD - 5))"
    if wait_log fdb peer "$since" 'ACC peer probes-done' $((NET_HOLD + 60)); then
        out=$(jlog fdb peer "$since")
        echo "$out" >"$work/net-peer.held.log"
        probe_results "$out" "fdb:peer"
    else
        fail "the held connection" "peer did not finish; $(jlog fdb peer "$since" | tail -3 | tr '\n' ';')"
    fi
    out=$(jlog cicada server "$since")
    detail=$(g "tcp 9000 from $peer" <<<"$out" | wc -l)
    check "the server answered both messages of the held connection" test "$detail" -ge 2
    net_members >"$work/net-members.1"
}

# Member addresses stay put across a restart, a digest change and another
# stack going down and up.
net_stable() {
    log "networks: addresses across restart, digest change and another stack's down and up"
    local garage0 garage1
    garage0=$(maddr garage garage)
    garage1=$(awk '$1 == "garage" && $2 == "garage" {print $3}' "$work/net-members.1")
    detail="before: $(grep -v '^garage garage ' "$work/net-members.0" | tr '\n' ';') after: $(grep -v '^garage garage ' "$work/net-members.1" | tr '\n' ';')"
    check "fdb's and cicada's member addresses outlived garage down and up" \
        test "$(grep -v '^garage garage ' "$work/net-members.0")" = "$(grep -v '^garage garage ' "$work/net-members.1")"
    detail="before $garage0, after $garage1"
    check "garage.$MESH took the same address again, the lowest free" test "$garage0" = "$garage1"
    local stack_addrs
    stack_addrs="$(saddr cicada server) $(saddr cicada ui) $(saddr fdb peer) $(saddr fdb fdb)"
    detail="before $(cat "$work/net-stack-addresses.0"), after $stack_addrs"
    check "the stack addresses outlived garage down and up" test "$stack_addrs" = "$(cat "$work/net-stack-addresses.0")"

    local since out server_fdb server_garage
    server_fdb=$(maddr fdb server)
    server_garage=$(maddr garage server)
    since=$(now)
    net_restart_probes cicada server server
    out=$(jlog cicada server "$since")
    detail=$(g ' ADDR ' <<<"$out")
    check "after stack restart, server's eth0 carries $server_fdb/32 and $server_garage/32 again" \
        has "$detail" "inet $server_fdb/32 " "inet $server_garage/32 "
    detail=$(net_members | tr '\n' ';')
    check "after stack restart, the member addresses are unchanged" test "$(net_members)" = "$(cat "$work/net-members.1")"

    log "networks: a digest change of the server"
    since=$(now)
    net_up net-cicada-next --wait server ui 2>&1 | tee "$work/net-up-next.log" ||
        fail "stack up cicada-next --wait" "failed"
    detail=$(g -i 'restarting\|leaving\|starting' "$work/net-up-next.log")
    check "stack up restarts only the server" \
        sh -c "grep -q 'restarting server' '$work/net-up-next.log' && ! grep -q 'restarting.*ui' '$work/net-up-next.log'"
    if wait_log cicada server "$since" 'ACC server probes-done' 240; then
        out=$(jlog cicada server "$since")
        echo "$out" >"$work/net-server.next.log"
        detail=$(g VMJSON <<<"$out")
        check "the server boots the new digest" grep -q "${PY_NEXT#*@}" <<<"$detail"
        detail=$(g ' ADDR ' <<<"$out")
        check "after the digest change, server's eth0 carries $server_fdb/32 and $server_garage/32" \
            has "$detail" "inet $server_fdb/32 " "inet $server_garage/32 "
        probe_results "$out" "cicada:server (new digest)"
    else
        fail "server after the digest change" "no probes-done; $(jlog cicada server "$since" | tail -3 | tr '\n' ';')"
    fi
    detail=$(net_members | tr '\n' ';')
    check "after the digest change, the member addresses are unchanged" test "$(net_members)" = "$(cat "$work/net-members.1")"

    log "networks: FoundationDB from cicada once more"
    local key
    key=$(cat "$work/net-fdb-key.txt")
    since=$(now)
    ars stack restart cicada fdb-client
    wait_log cicada fdb-client "$since" 'cicada:fdb-client: exiting' 240 || true
    out=$(jlog cicada fdb-client "$since")
    echo "$out" >"$work/net-fdb-client.again.log"
    detail=$(g 'ACC fdb-client' <<<"$out" | g -v HOSTS | tail -5)
    check "fdb-client, run again, finds the database and reads $key" has "$out" "ACC fdb-client EXISTS" "KEY .*$key"
}

net_down() {
    log "networks: stack down of all three"
    local stack
    net_ruleset >"$work/net-ruleset.before-down.nft"
    for stack in cicada garage fdb; do
        ars stack down "$stack" --volumes 2>&1 | tee -a "$work/net-down.log" || fail "stack down $stack --volumes" "failed"
    done
    detail=$(net_members)
    check "no member address is left" test -z "$detail"
    detail=$(for stack in cicada garage fdb; do net_units "$stack"; done)
    check "no unit file of fdb, garage or cicada is left" test -z "$detail"
    ars stack ls >"$work/net-ls-after.txt" 2>&1 || true
    detail=$(cat "$work/net-ls-after.txt")
    check "stack ls lists none of them" sh -c "! grep -Eq '^(fdb|garage|cicada) ' '$work/net-ls-after.txt'"
    local left="" address
    net_ruleset >"$work/net-ruleset.after-down.nft"
    for address in $(awk '{print $3}' "$work/net-members.0"); do
        grep -q "\b${address//./\\.}\b" "$work/net-ruleset.after-down.nft" && left+="$address "
    done
    detail="still named: $left"
    check "the stack table names no member address once they are down" test -z "$left"
}

NET_TESTS="net_unpulled net_link_gate net_guest net_fdb net_enforce net_held net_stable net_down"
