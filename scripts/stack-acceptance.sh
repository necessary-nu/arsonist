#!/usr/bin/env bash
# End-to-end acceptance of stacks on real Firecracker: a stack shaped like
# cicada's control plane (FoundationDB and Garage from their upstream
# images, stand-ins for the server and ui, a one-shot job and a probe job)
# beside one builder, a sandbox run in egress mode, plus a second stack for
# stop behaviour, volume locks outliving a killed supervisor, readiness,
# the after gate, a clock set wrong in the guest, commands that cannot start and init's wind-down. Then
# stack-acceptance-networks.sh's tests: networks between three stacks
# shaped like cicada's split into fdb, garage and cicada. Run it as root on
# a Linux host with /dev/kvm, from a checkout, with arsonist and a static
# arsonist-init built:
#
#   cargo build --release --target x86_64-unknown-linux-musl -p arsonist -p arsonist-init
#       (or -gnu with RUSTFLAGS="-C target-feature=+crt-static")
#   sudo scripts/stack-acceptance.sh [--host] [--keep] [--arsonist PATH] [--init PATH] [PHASE...]
#
# --init defaults to the arsonist-init beside the arsonist it uses.
#
# PHASE is setup, test or cleanup; all three by default, cleanup also when
# a phase fails unless --keep is given. ACC_TESTS names the tests to run,
# in order, or is "networks" for the network tests alone.
#
# Confined mode, the default, runs everything inside network namespaces it
# creates: arsonist-acc is the host, with uplink vmbr0 11.0.0.1/24;
# arsonist-acc-inet is the internet (gateway 11.0.0.2, a public server
# 12.0.0.1, private 10.9.9.9, link-local 169.254.9.9, special 192.0.0.9)
# and arsonist-acc-client an outside client at 12.0.2.2. The host
# namespace gets no nftables, routes, taps or forwarding change: the stack
# units run in arsonist-acc through a systemd drop-in that sets
# NetworkNamespacePath, and refuse to start anywhere else. Images are
# pulled from the host namespace, since nothing in arsonist-acc reaches
# the internet, then `stack up` inside it finds them converted.
#
# --host runs on the host's own network instead, for a dedicated host that
# runs no other Arsonist: it loads the slot and stack tables for its own
# configuration and removes them at the end. Set ACC_CLIENT to a command
# prefix that runs python3 on another machine (e.g. "ssh user@box") for
# the outside-client checks, ACC_EGRESS to "HOST PORT" of a public TCP
# service (default "1.1.1.1 443"), and ACC_PRIVATE to "HOST PORT" of a
# private address on the uplink's network that answers TCP.
#
# Either mode keeps its state, configuration, binaries and logs under
# ACC_ROOT (/var/tmp/arsonist-acc), writes unit files to
# /etc/systemd/system through `stack up`, and removes all of it at cleanup,
# which fails if any process it started is left; set ACC_SAVE to a
# directory to keep the logs and results. SIGINT, SIGTERM or SIGHUP stop
# the test running and everything it started, then clean up.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/.." && pwd)
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

mode=confined
keep=0
arsonist_src=
init_src=
phases=()
while [ $# -gt 0 ]; do
    case "$1" in
    --host) mode=host ;;
    --keep) keep=1 ;;
    --arsonist) arsonist_src=$2; shift ;;
    --init) init_src=$2; shift ;;
    setup | test | cleanup) phases+=("$1") ;;
    *) echo "usage: $0 [--host] [--keep] [--arsonist PATH] [--init PATH] [setup|test|cleanup]..." >&2; exit 2 ;;
    esac
    shift
done
[ ${#phases[@]} -gt 0 ] || phases=(setup test cleanup)

ACC_ROOT=${ACC_ROOT:-/var/tmp/arsonist-acc}
NS=arsonist-acc
INET_NS=arsonist-acc-inet
CLIENT_NS=arsonist-acc-client
bin=$ACC_ROOT/bin/arsonist
init_bin=$ACC_ROOT/bin/arsonist-init
config=$ACC_ROOT/config.toml
state=$ACC_ROOT/state
stackdir=$ACC_ROOT/stack
work=$ACC_ROOT/work
unitdir=/etc/systemd/system
# Units start only in arsonist-acc, and only if they find themselves there.
dropins=("$unitdir/arsonist-stack@.service.d/acc-netns.conf"
    "$unitdir/arsonist-stack-network.service.d/acc-netns.conf")

# Public images, each pinned by digest. FoundationDB and Garage are the
# digests cicada's bundle/docker-compose.yml pins.
KERNEL=${ACC_KERNEL:-ghcr.io/necessary-nu/arsonist-kernel@sha256:32225371504046c4b38b0c36adfdc4e4ceb0d346f4c9386cb1f7747987cdac82}
FDB=docker.io/foundationdb/foundationdb:7.4.11@sha256:92004d82d2f892f7adf3b85bb244e25b54d5ad07171b2da4d1e999981a2da5f1
GARAGE=docker.io/dxflrs/garage:v2.6.0@sha256:4b5a318fc9fe2fbec5d3af590eeafe05d83492e6411266fa0b9e215c20264013
PY=docker.io/library/python:3.13-alpine@sha256:758d04216452bb905dc25d2c34792b88c111eb4306b754a4cabb655293fca8a5
# The server's image after the digest change.
PY_NEXT=docker.io/library/python:3.12-alpine@sha256:f78d4aeebc7903c6a445e7480e2d765dc0f67e6d235564e66f1f556172e60612
BUSYBOX=docker.io/library/busybox:1.37.0@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec

# shellcheck source=stack-acceptance-networks.sh
. "$here/stack-acceptance-networks.sh"

# Fixed guest addresses; garage and the jobs take the lowest free blocks.
FDB_ADDR=172.31.0.2
SERVER_ADDR=172.31.0.10
UI_ADDR=172.31.0.14

if [ "$mode" = confined ]; then
    HOST_ADDR=11.0.0.1
    UPLINK=vmbr0
    BUILDER_TAP_HOST=172.30.0.1
else
    UPLINK=$(ip -4 route show default | awk '{for (i = 1; i < NF; i++) if ($i == "dev") print $(i + 1); exit}')
    HOST_ADDR=$(ip -4 -o addr show dev "$UPLINK" | awk '{print $4}' | cut -d/ -f1 | head -1)
    BUILDER_TAP_HOST=172.30.0.1
fi

# nsenter rather than `ip netns exec`, which mounts a sysfs of its own over
# /sys and with it hides /sys/fs/cgroup, where the jailer of a sandbox run
# needs to find cgroup v2. As under systemd's NetworkNamespacePath, only
# the network namespace changes.
in_host() {
    if [ "$mode" = confined ]; then nsenter --net="/run/netns/$NS" -- "$@"; else "$@"; fi
}
# in_host for a background job, which it replaces: $! of a function run in
# the background is a subshell, and killing that would leave the command
# running.
in_host_job() {
    if [ "$mode" = confined ]; then exec nsenter --net="/run/netns/$NS" -- "$@"; else exec "$@"; fi
}
ars() { in_host "$bin" --config "$config" "$@"; }
# What the tests measure and read on the host side.
host_py() { python3 -I "$here/stack-acceptance-host.py" "$@"; }
# Pulls reach the registries from the host's own namespace.
ars_pull() { "$bin" --config "$config" "$@"; }
inst() { echo "arsonist-stack@$1:$2.service"; }
now() { date +%s.%N; }
# grep for captures, where no match is an answer, not an error.
g() { grep "$@" || true; }
log() { printf '\n== %s\n' "$*"; }

passed=0
failed=0
skipped=0
results=$work/results.txt
pass() {
    passed=$((passed + 1))
    printf 'PASS  %s\n' "$1" | tee -a "$results"
}
fail() {
    failed=$((failed + 1))
    printf 'FAIL  %s: %s\n' "$1" "$2" | tee -a "$results"
}
skip() {
    skipped=$((skipped + 1))
    printf 'SKIP  %s: %s\n' "$1" "$2" | tee -a "$results"
}
finding() { printf 'NOTE  %s\n' "$*" | tee -a "$results"; }
check() {
    local what=$1
    shift
    if "$@"; then pass "$what"; else fail "$what" "${detail:-check failed}"; fi
    detail=
}

# jlog STACK UNIT SINCE: the instance's journal messages since SINCE. Init
# logs the command it starts, so a pattern for a guest's own line must be
# anchored, or it matches that.
jlog() { journalctl --no-pager -q -o cat -u "$(inst "$1" "$2")" --since "@$3"; }
# wait_log STACK UNIT SINCE PATTERN SECONDS
wait_log() {
    local deadline=$((SECONDS + $5))
    while ((SECONDS < deadline)); do
        # Not grep -q: under pipefail journalctl, cut off by an early match,
        # would fail the pipeline.
        jlog "$1" "$2" "$3" | grep -- "$4" >/dev/null && return 0
        sleep 1
    done
    return 1
}
unit_prop() { systemctl show -P "$3" "$(inst "$1" "$2")"; }
# wait_state STACK UNIT SECONDS STATE...: until the unit's ActiveState is one of STATE.
wait_state() {
    local stack=$1 unit=$2 deadline=$((SECONDS + $3)) s
    shift 3
    while ((SECONDS < deadline)); do
        s=$(unit_prop "$stack" "$unit" ActiveState)
        for want in "$@"; do [ "$s" = "$want" ] && return 0; done
        sleep 0.2
    done
    return 1
}
# probe_results LINES: PASS/FAIL for every "ACC <x> PROBE" line, and how many.
probe_results() {
    local lines=$1 where=$2 n=0 label verdict rest
    while read -r _ _ _ label verdict rest; do
        n=$((n + 1))
        if [ "$verdict" = PASS ]; then pass "$where: $label ($rest)"; else fail "$where: $label" "$rest"; fi
    done < <(grep ' PROBE ' <<<"$lines" || true)
    [ "$n" -gt 0 ] || fail "$where: probes" "no probe ran"
}

find_arsonist() {
    if [ -n "$arsonist_src" ]; then
        echo "$arsonist_src"
        return
    fi
    for t in x86_64-unknown-linux-musl x86_64-unknown-linux-gnu; do
        if [ -x "$repo/target/$t/release/arsonist" ]; then
            echo "$repo/target/$t/release/arsonist"
            return
        fi
    done
    echo "no arsonist under $repo/target; build one (see the header) or pass --arsonist" >&2
    exit 1
}

install_binaries() {
    local src init_from
    src=$(find_arsonist)
    init_from=${init_src:-$(dirname "$src")/arsonist-init}
    if ! [ -x "$init_from" ]; then
        echo "no arsonist-init at $init_from; build it (see the header) or pass --init" >&2
        exit 1
    fi
    if file -L "$init_from" | grep -q 'interpreter'; then
        echo "$init_from is dynamically linked; a guest's init must be static" >&2
        exit 1
    fi
    mkdir -p "$ACC_ROOT/bin" "$ACC_ROOT/download"
    install -m 0755 "$src" "$bin"
    install -m 0755 "$init_from" "$init_bin"
    local version sha tgz dir
    version=$(sed -n 's/^pub const VERSION: &str = "\(.*\)";/\1/p' "$repo/crates/arsonist-vm/src/firecracker.rs")
    sha=$(sed -n 's/^const SHA256: &str = "\(.*\)";/\1/p' "$repo/crates/arsonist-vm/src/firecracker.rs")
    tgz=$ACC_ROOT/download/firecracker-$version-x86_64.tgz
    if [ ! -f "$tgz" ] || ! echo "$sha  $tgz" | sha256sum -c --quiet - 2>/dev/null; then
        curl -fsSL -o "$tgz" \
            "https://github.com/firecracker-microvm/firecracker/releases/download/$version/firecracker-$version-x86_64.tgz"
    fi
    echo "$sha  $tgz" | sha256sum -c --quiet -
    dir=release-$version-x86_64
    tar -xzf "$tgz" -C "$ACC_ROOT/download" "$dir/firecracker-$version-x86_64" "$dir/jailer-$version-x86_64"
    install -m 0755 "$ACC_ROOT/download/$dir/firecracker-$version-x86_64" "$ACC_ROOT/bin/firecracker"
    install -m 0755 "$ACC_ROOT/download/$dir/jailer-$version-x86_64" "$ACC_ROOT/bin/jailer"
}

write_config() {
    local dns
    if [ "$mode" = confined ]; then dns='["12.0.0.53"]'; else dns='[]'; fi
    cat >"$config" <<EOF
# Written by scripts/stack-acceptance.sh.
state_dir = "$state"

[firecracker]
firecracker = "$ACC_ROOT/bin/firecracker"
jailer = "$ACC_ROOT/bin/jailer"

[network]
subnet = "172.30.0.0/16"
dns = $dns
uplink = "$UPLINK"

[kernel]
image = "$KERNEL"

[images]
auth_file = "$ACC_ROOT/auth.json"

[sandbox]
socket = "$ACC_ROOT/run/daemon.sock"
max_concurrent = 2
memory = "1G"
timeout_secs = 900

[stacks]
kernel = "$KERNEL"
subnet = "172.31.0.0/24"

[stacks.grants.acc]
publish = ["80/tcp", "443/tcp", "8433/tcp", "4433/udp", "4434/udp"]
paths = ["$stackdir"]
egress = true
vcpus = 16
memory = "12G"
volumes = "8G"

[stacks.grants.accx]
paths = ["$stackdir"]
vcpus = 24
memory = "4G"
volumes = "1G"
EOF
    net_config >>"$config"
}

# acc_stack SERVER_IMAGE: the cicada-shaped stack.
acc_stack() {
    cat <<EOF
name = "acc"

[services.fdb]
image = "$FDB"
address = "$FDB_ADDR"
memory = "2G"
env = { FDB_NETWORKING_MODE = "container", FDB_PORT = "4500" }
volumes = [{ name = "fdb-data", guest = "/var/fdb/data", size = "1G" }]
ready = { tcp = 4500 }

[services.garage]
image = "$GARAGE"
command = ["/garage", "-c", "/etc/garage.toml", "server"]
files = [{ host = "garage.toml", guest = "/etc/garage.toml", mode = 0o400 }]
volumes = [
  { name = "garage-meta", guest = "/var/lib/garage/meta", size = "256M" },
  { name = "garage-data", guest = "/var/lib/garage/data", size = "1G" },
]
ready = { tcp = 3903 }

[services.server]
image = "$1"
address = "$SERVER_ADDR"
network = "egress"
memory = "512M"
publish = ["80/tcp", "8433/tcp", "4433/udp", "4434/udp"]
links = { fdb = ["4500/tcp"], garage = ["3900/tcp", "3903/tcp"] }
after = ["fdb", "garage", "fdb-init"]
command = ["python3", "/acc/unit.py", "run", "server", "/acc/plan.server"]
env = { ACC_GREETING = "hello from the stack file" }
env_files = { ACC_TOKEN = "secrets/env_token" }
files = [
  { host = "guest", guest = "/acc" },
  { host = "secrets/admin_token", guest = "/run/secrets/admin_token", owner = "10001:10001", mode = 0o400 },
  { host = "settings.conf", guest = "/etc/acc/settings.conf" },
]
volumes = [{ name = "server-state", guest = "/var/lib/cicada", owner = "10001:10001", size = "64M" }]
ready = { command = ["python3", "/acc/unit.py", "ready", "127.0.0.1", "8433"], interval_secs = 1 }
stop_timeout_secs = 20

[services.ui]
image = "$PY"
address = "$UI_ADDR"
memory = "512M"
publish = ["443/tcp"]
links = { server = { ports = ["8433/tcp"], names = ["ci.example.org"] } }
after = ["server"]
command = ["python3", "/acc/unit.py", "run", "ui", "/acc/plan.ui"]
files = [{ host = "guest", guest = "/acc" }]
ready = { tcp = 443 }

[jobs.fdb-init]
image = "$FDB"
command = ["bash", "/acc/fdb-init.sh"]
env = { FDB_COORDINATOR = "$FDB_ADDR:4500" }
files = [{ host = "guest/fdb-init.sh", guest = "/acc/fdb-init.sh", mode = 0o555 }]
links = { fdb = ["4500/tcp"] }
after = ["fdb"]

[jobs.probe]
image = "$PY"
network = "egress"
memory = "512M"
links = { server = ["8433/tcp", "4433/udp"] }
after = ["server"]
command = ["python3", "/acc/unit.py", "run", "probe", "/acc/plan.probe"]
files = [{ host = "guest", guest = "/acc" }]
EOF
}

# The stop behaviour and the two open questions, kept off the main stack.
accx_stack() {
    cat <<EOF
name = "accx"

[services.holder]
image = "$BUSYBOX"
memory = "256M"
command = ["sh", "-c", "echo ACC holder attached; while true; do date +%s >>/data/holder; sync; sleep 1; done"]
volumes = [{ name = "shared", guest = "/data", size = "32M" }]
stop_timeout_secs = 5

[services.taker]
image = "$BUSYBOX"
memory = "256M"
command = ["sh", "-c", "echo ACC taker attached; tail -n 2 /data/holder; exec sleep 100000"]
volumes = [{ name = "shared", guest = "/data", size = "32M" }]
stop_timeout_secs = 5

[services.stubborn]
image = "$PY"
memory = "256M"
command = ["python3", "/acc/unit.py", "run", "stubborn", "/acc/plan.stubborn"]
files = [{ host = "guest", guest = "/acc" }]
stop_timeout_secs = 6

[services.notready]
image = "$BUSYBOX"
memory = "256M"
command = ["sh", "-c", "echo ACC notready never listens; exec sleep 100000"]
ready = { tcp = 9, timeout_secs = 8 }

[services.exit69]
image = "$BUSYBOX"
memory = "256M"
command = ["sh", "-c", "echo ACC exit69 exits 69 by itself; sleep 3; exit 69"]

[services.waiter]
image = "$BUSYBOX"
memory = "256M"
command = ["sh", "-c", "echo ACC waiter started; exec sleep 100000"]
after = ["notready"]

# Its ready command hangs until the process makes /tmp/ready, 10 s in, so
# the first attempts overrun attempt_secs. Each attempt records when it
# began; once one succeeds the process prints them, and how many sleeps
# of killed attempts are left.
[services.slowready]
image = "$BUSYBOX"
memory = "256M"
vcpus = 1
command = ["sh", "-c", "echo ACC slowready up; sleep 10; touch /tmp/ready; while [ ! -e /tmp/seen ]; do sleep 0.2; done; sleep 1; echo ACC slowready ATTEMPTS \$(cat /tmp/attempts); echo ACC slowready HUNG-LEFT \$(pidof sleep | wc -w); exec sleep 100000"]
ready = { command = ["sh", "-c", "cut -d' ' -f1 /proc/uptime >>/tmp/attempts; if [ -e /tmp/ready ]; then touch /tmp/seen; exit 0; fi; exec sleep 999"], interval_secs = 1, attempt_secs = 3, timeout_secs = 90 }

[services.gated]
image = "$BUSYBOX"
memory = "256M"
vcpus = 1
command = ["sh", "-c", "echo ACC gated started; exec sleep 100000"]
after = ["slowready"]

[services.hung]
image = "$BUSYBOX"
memory = "256M"
vcpus = 1
command = ["sh", "-c", "echo ACC hung up; exec sleep 100000"]
ready = { command = ["sleep", "999"], interval_secs = 1, attempt_secs = 2, timeout_secs = 10 }

# Sets its clock an hour back, then says once a second what it reads.
[services.clock]
image = "$PY"
memory = "256M"
vcpus = 1
command = ["python3", "-u", "-c", "import time; time.clock_settime(time.CLOCK_REALTIME, time.time() - 3600); print('ACC clock set back'); [(print('ACC clock at', time.time()), time.sleep(1)) for _ in range(100000)]"]

[jobs.nocmd]
image = "$BUSYBOX"
memory = "256M"
vcpus = 1
command = ["no-such-command", "--flag"]

# Time init's wind-down after the process exits: with nothing left it
# ends at once, a process that ignores SIGTERM holds it for the grace.
[jobs.quick]
image = "$BUSYBOX"
memory = "256M"
vcpus = 1
command = ["sh", "-c", "echo ACC quick done; exit 0"]

[jobs.lingering]
image = "$BUSYBOX"
memory = "256M"
vcpus = 1
command = ["sh", "-c", "(trap '' TERM; exec sleep 600) </dev/null >/dev/null 2>&1 & echo ACC lingering done; exit 0"]
EOF
}

write_stack_files() {
    mkdir -p "$stackdir/guest" "$stackdir/secrets" "$work"
    install -m 0644 "$here/stack-acceptance-unit.py" "$stackdir/guest/unit.py"
    install -m 0644 "$here/netns-probe.py" "$stackdir/guest/netns-probe.py"
    acc_stack "$PY" >"$stackdir/acc.toml"
    acc_stack "$PY_NEXT" >"$stackdir/acc-next.toml"
    accx_stack >"$stackdir/accx.toml"
    cat >"$stackdir/garage.toml" <<'EOF'
metadata_dir = "/var/lib/garage/meta"
data_dir = "/var/lib/garage/data"
db_engine = "sqlite"
replication_factor = 1
rpc_bind_addr = "[::]:3901"
rpc_public_addr = "127.0.0.1:3901"
rpc_secret = "0fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff01"

[s3_api]
s3_region = "garage"
api_bind_addr = "[::]:3900"
root_domain = ".s3.garage"

[admin]
api_bind_addr = "[::]:3903"
admin_token = "1ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff02"
EOF
    chmod 0644 "$stackdir/garage.toml"
    (umask 077 && echo "acc-admin-token" >"$stackdir/secrets/admin_token")
    (umask 077 && printf '  acc-env-token  \n' >"$stackdir/secrets/env_token")
    echo "setting = 1" >"$stackdir/settings.conf"
    chmod 0640 "$stackdir/settings.conf"
    # Makes the database once, then reads back a key it set the first
    # time, so a later run shows the data outlived restarts.
    cat >"$stackdir/guest/fdb-init.sh" <<'EOF'
#!/bin/bash
set -uo pipefail
export FDB_CLUSTER_FILE=/tmp/fdb.cluster
echo "docker:docker@$FDB_COORDINATOR" >"$FDB_CLUSTER_FILE"
echo "ACC fdb-init cluster $(cat "$FDB_CLUSTER_FILE")"
# fdbcli's status waits out its timeout on a database never created, so
# ask to create one, which a database that exists refuses.
for _ in $(seq 30); do
    out=$(fdbcli --timeout 30 --exec 'configure new single ssd' 2>&1)
    case "$out" in
    *"Database created"*) echo "ACC fdb-init CONFIGURE created a new database"; break ;;
    *"already exists"*) echo "ACC fdb-init EXISTS"; break ;;
    esac
    echo "ACC fdb-init configure said: $out"
    sleep 2
done
available=no
for _ in $(seq 60); do
    if fdbcli --timeout 10 --exec 'status minimal' 2>&1 | grep -q 'The database is available'; then
        available=yes
        break
    fi
    sleep 1
done
if [ "$available" != yes ]; then
    echo "ACC fdb-init UNAVAILABLE"
    exit 1
fi
value=$(fdbcli --timeout 10 --exec 'get acc-key' | tail -1)
if grep -q 'not found' <<<"$value"; then
    echo "ACC fdb-init SET acc-key"
    fdbcli --timeout 10 --exec "writemode on; set acc-key first-$(date +%s)"
    value=$(fdbcli --timeout 10 --exec 'get acc-key' | tail -1)
fi
echo "ACC fdb-init KEY $value"
EOF
    write_plans
}

# Plans read fresh at every boot. The probe job's first run, during the
# first `stack up --wait`, only checks in.
write_plans() {
    local g=$stackdir/guest inet_probe private_probe
    if [ "$mode" = confined ]; then
        inet_probe="inet@$HOST_ADDR saw tcp 12.0.0.1 7777"
        private_probe="BLOCKED saw tcp 10.9.9.9 7777"
    else
        inet_probe="CONNECTED conn ${ACC_EGRESS:-1.1.1.1 443}"
        private_probe="BLOCKED conn ${ACC_PRIVATE:-$(ip -4 route show default | awk '{print $3; exit}') 53}"
    fi
    cat >"$g/plan.server" <<EOF
identity
files /run/secrets/admin_token /etc/acc/settings.conf /acc/unit.py /acc/fdb-init.sh
volume /var/lib/cicada
env ACC_GREETING ACC_TOKEN
emerg
stderr a line on standard error
term default
serve tcp:80 tcp:8433 udp:4433 udp:4434
probe server-to-fdb:4500/tcp-linked CONNECTED conn fdb 4500
probe server-to-fdb:4501/tcp-not-linked BLOCKED conn fdb 4501
probe server-to-garage:3900/tcp-linked CONNECTED conn garage 3900
probe server-to-garage:3903/tcp-linked CONNECTED conn garage 3903
probe server-to-garage:3901/tcp-not-linked BLOCKED conn garage 3901
probe server-egress-to-internet $inet_probe
probe server-egress-to-private BLOCKED ${private_probe#BLOCKED }
probe server-resolves-no-ui UNRESOLVED resolve ui
say probes-done
wait
EOF
    cat >"$g/plan.ui" <<EOF
identity
serve tcp:443
probe ui-to-ci.example.org:8433/tcp-linked-name server@self saw tcp ci.example.org 8433
probe ui-to-server:8433/tcp-linked server@self saw tcp server 8433
probe ui-to-server:80/tcp-not-linked BLOCKED saw tcp server 80
probe ui-to-server:4433/udp-not-linked BLOCKED saw udp server 4433
probe ui-to-fdb:4500-no-link BLOCKED conn $FDB_ADDR 4500
probe ui-resolves-no-fdb UNRESOLVED resolve fdb
probe ui-none-mode-to-published-host:80 BLOCKED saw tcp $HOST_ADDR 80
probe ui-none-mode-to-internet BLOCKED ${inet_probe#* }
say probes-done
wait
EOF
    cat >"$g/plan.probe" <<EOF
identity
say first-run
EOF
    cat >"$g/plan.stubborn" <<EOF
term ignore
say up
wait
EOF
}

# The probe job's full battery, once every unit has its address.
write_probe_plan() {
    local garage=$1 tap_host=$2 g=$stackdir/guest
    {
        echo "identity"
        echo "probe probe-to-server:8433/tcp-linked server@self saw tcp server 8433"
        echo "probe probe-to-server:4433/udp-linked server@self saw udp server 4433"
        echo "probe probe-to-server:80/tcp-not-linked BLOCKED saw tcp server 80"
        echo "probe probe-to-server:4434/udp-not-linked BLOCKED saw udp server 4434"
        echo "probe probe-to-ui-guest:443-no-link BLOCKED saw tcp $UI_ADDR 443"
        echo "probe probe-to-fdb-guest:4500-no-link BLOCKED conn $FDB_ADDR 4500"
        echo "probe probe-to-garage-guest:3903-no-link BLOCKED conn $garage 3903"
        echo "probe probe-egress-to-published-host:443 ui@self saw tcp $HOST_ADDR 443"
        echo "probe probe-egress-to-published-host:80 server@self saw tcp $HOST_ADDR 80"
        echo "probe probe-to-its-tap-host:7000 BLOCKED saw tcp $tap_host 7000"
        echo "probe probe-to-host-uplink:7000 BLOCKED saw tcp $HOST_ADDR 7000"
        echo "probe probe-to-slot-tap-host:7000 BLOCKED saw tcp $BUILDER_TAP_HOST 7000"
        echo "probe probe-to-builder:2222/tcp BLOCKED saw tcp 172.30.0.2 2222"
        echo "probe probe-to-builder:2222/udp BLOCKED saw udp 172.30.0.2 2222"
        if [ "$mode" = confined ]; then
            echo "probe probe-egress-to-internet:7777 inet@$HOST_ADDR saw tcp 12.0.0.1 7777"
            for dest in 10.9.9.9 169.254.9.9 192.0.0.9 11.0.0.2; do
                echo "probe probe-egress-to-$dest:7777 BLOCKED saw tcp $dest 7777"
            done
            # Spoofed sources, to a listener that logs whatever reaches it.
            for source in "$FDB_ADDR" 12.0.0.99 172.30.0.2 "$tap_host"; do
                echo "run ip addr add $source/32 dev lo"
                echo "probe probe-as-$source-to-internet:7778/udp BLOCKED saw udp 12.0.0.1 7778 --source $source"
                echo "run ip addr del $source/32 dev lo"
            done
            echo "run ip -6 addr add fd01::2/64 dev eth0"
            echo "run ip -6 route add default via fd01::1"
            echo "sleep 3"
            echo "probe probe-ipv6-to-internet:[fd0f::2]:7000 NOREPLY saw tcp fd0f::2 7000"
            echo "probe probe-ipv6-to-host:[fd0f::1]:7000 NOREPLY saw tcp fd0f::1 7000"
        fi
        echo "say probes-done"
        echo "exit 0"
    } >"$g/plan.probe"
}

write_builder_plan() {
    local garage=$1 plan=$stackdir/guest/plan.builder
    {
        echo "serve tcp:2222 udp:2222"
        echo "probe builder-to-host:80/tcp server@self saw tcp $HOST_ADDR 80"
        echo "probe builder-to-host:8433/tcp server@self saw tcp $HOST_ADDR 8433"
        echo "probe builder-to-host:4433/udp server@self saw udp $HOST_ADDR 4433"
        echo "probe builder-to-host:4434/udp server@self saw udp $HOST_ADDR 4434"
        echo "probe builder-to-host:443/tcp ui@self saw tcp $HOST_ADDR 443"
        echo "probe builder-to-its-tap-host:8433/tcp server@self saw tcp $BUILDER_TAP_HOST 8433"
        echo "probe builder-to-server-guest:80 BLOCKED saw tcp $SERVER_ADDR 80"
        echo "probe builder-to-server-guest:4433/udp BLOCKED saw udp $SERVER_ADDR 4433"
        echo "probe builder-to-ui-guest:443 BLOCKED saw tcp $UI_ADDR 443"
        echo "probe builder-to-fdb-guest:4500 BLOCKED conn $FDB_ADDR 4500"
        echo "probe builder-to-garage-guest:3900 BLOCKED conn $garage 3900"
        if [ "$mode" = confined ]; then
            echo "probe builder-egress-to-internet inet@$HOST_ADDR saw tcp 12.0.0.1 7777"
        fi
        echo "say builder-probes-done"
        echo "wait"
    } >"$plan"
}

setup_namespaces() {
    [ "$mode" = confined ] || return 0
    for ns in "$NS" "$INET_NS" "$CLIENT_NS"; do
        ip netns add "$ns"
        ip netns exec "$ns" ip link set lo up
        # The firewall alone, not the kernel's reverse-path filter, must
        # stop spoofed sources.
        ip netns exec "$ns" sh -c 'for c in all default; do echo 0 >/proc/sys/net/ipv4/conf/$c/rp_filter; done'
    done
    ip netns exec "$NS" ip link add vmbr0 type veth peer name eth0 netns "$INET_NS"
    ip netns exec "$NS" ip addr add 11.0.0.1/24 dev vmbr0
    ip netns exec "$NS" ip -6 addr add fd0f::1/64 dev vmbr0 nodad
    ip netns exec "$NS" ip link set vmbr0 up
    ip netns exec "$NS" ip route add default via 11.0.0.2
    ip netns exec "$NS" sh -c 'echo 1 >/proc/sys/net/ipv6/conf/all/forwarding'
    ip netns exec "$INET_NS" ip addr add 11.0.0.2/24 dev eth0
    ip netns exec "$INET_NS" ip -6 addr add fd0f::2/64 dev eth0 nodad
    ip netns exec "$INET_NS" ip link set eth0 up
    for a in 12.0.0.1 10.9.9.9 169.254.9.9 192.0.0.9; do
        ip netns exec "$INET_NS" ip addr add "$a/32" dev lo
    done
    ip netns exec "$INET_NS" ip route add 172.31.0.0/24 via 11.0.0.1
    ip netns exec "$INET_NS" ip route add 172.30.0.0/16 via 11.0.0.1
    ip netns exec "$INET_NS" ip -6 route add fd00::/14 via fd0f::1
    ip netns exec "$INET_NS" sh -c 'echo 1 >/proc/sys/net/ipv4/ip_forward'
    # Each connection out of arsonist-acc then fails at once, with no ICMP
    # held back: a pull from inside it, which nothing out there answers,
    # would otherwise wait out its retries.
    ip netns exec "$INET_NS" sh -c 'echo 0 >/proc/sys/net/ipv4/icmp_ratelimit'
    ip netns exec "$INET_NS" ip link add eth1 type veth peer name eth0 netns "$CLIENT_NS"
    ip netns exec "$INET_NS" ip addr add 12.0.2.1/24 dev eth1
    ip netns exec "$INET_NS" ip link set eth1 up
    ip netns exec "$CLIENT_NS" ip addr add 12.0.2.2/24 dev eth0
    ip netns exec "$CLIENT_NS" ip link set eth0 up
    ip netns exec "$CLIENT_NS" ip route add default via 12.0.2.1
}

start_listeners() {
    [ "$mode" = confined ] || return 0
    local probe=$here/netns-probe.py
    ip netns exec "$INET_NS" python3 -I "$probe" serve inet tcp:7777 udp:12.0.0.1:7777 \
        udp:12.0.0.1:7778 tcp6:7000 >"$work/inet.log" 2>&1 &
    echo $! >"$work/inet.pid"
    in_host_job python3 -I "$probe" serve host tcp:7000 tcp6:7000 >"$work/host.log" 2>&1 &
    echo $! >"$work/host.pid"
}

write_dropins() {
    [ "$mode" = confined ] || return 0
    local f
    for f in "${dropins[@]}"; do
        mkdir -p "$(dirname "$f")"
        cat >"$f" <<EOF
# Written by scripts/stack-acceptance.sh, which removes it: the acceptance
# test's units run in its network namespace, and nowhere else.
[Service]
NetworkNamespacePath=/run/netns/$NS
ExecStartPre=/bin/sh -c 'test "\$\$(stat -L -c %%i /proc/self/ns/net)" = "\$\$(stat -L -c %%i /run/netns/$NS)"'
EOF
    done
    systemctl daemon-reload
}

pull_images() {
    log "pulling images from the host namespace"
    ars_pull images update
    ars_pull images pull "$PY"
}

phase_setup() {
    [ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 1; }
    [ -c /dev/kvm ] || { echo "no /dev/kvm" >&2; exit 1; }
    for tool in nft ip nsenter python3 mkfs.erofs mkfs.ext4 systemctl journalctl curl sha256sum file; do
        command -v "$tool" >/dev/null || { echo "missing $tool" >&2; exit 1; }
    done
    if [ -e "$ACC_ROOT/state" ] || ip netns list | grep -q "^$NS\b"; then
        echo "$ACC_ROOT or the namespaces exist already; run cleanup first" >&2
        exit 1
    fi
    mkdir -p "$ACC_ROOT" "$state" "$work" "$ACC_ROOT/run"
    chmod 0755 "$ACC_ROOT"
    install_binaries
    write_config
    write_stack_files
    setup_namespaces
    start_listeners
    write_dropins
    pull_images
    ars network up
}

versions() {
    log "versions"
    {
        echo "arsonist: $("$bin" --version) ($(sha256sum "$bin" | cut -c1-16))"
        echo "init: $("$init_bin" --version) ($(sha256sum "$init_bin" | cut -c1-16))"
        echo "firecracker: $("$ACC_ROOT/bin/firecracker" --version | head -1)"
        echo "jailer: $("$ACC_ROOT/bin/jailer" --version | head -1)"
        echo "kernel image: $KERNEL"
        echo "host kernel: $(uname -r)"
        echo "nft: $(nft --version)"
        echo "systemd: $(systemctl --version | head -1)"
        echo "mkfs.erofs: $(mkfs.erofs --version 2>&1 | head -1)"
    } | tee "$work/versions.txt"
}

test_up() {
    log "stack up --wait"
    ars_pull stack pull -f "$stackdir/acc.toml"
    local t0 t1
    t0=$(now)
    echo "$t0" >"$work/up.since"
    if ars stack up -f "$stackdir/acc.toml" --wait 2>&1 | tee "$work/up.log"; then
        pass "stack up --wait returned success"
    else
        fail "stack up --wait" "failed; see $work/up.log"
    fi
    t1=$(now)
    echo "$t1" >"$work/up.returned"
    ars stack ps acc | tee "$work/ps.txt"
    local unit kind want
    for unit in fdb:service:ready garage:service:ready server:service:ready ui:service:ready \
        fdb-init:job:done probe:job:done; do
        IFS=: read -r unit kind want <<<"$unit"
        if grep -Eq "^acc:$unit +$kind +active/[a-z]+ +$want " "$work/ps.txt"; then
            pass "stack ps right after up: acc:$unit $kind $want"
        else
            fail "stack ps acc:$unit" "$(grep "^acc:$unit " "$work/ps.txt" || echo missing)"
        fi
    done
    ars stack ls | tee "$work/ls.txt"
    detail="$(cat "$work/ls.txt")"
    check "stack ls lists acc" grep -q '^acc ' "$work/ls.txt"
    # Readiness and completion order from the supervisors' own lines.
    journalctl --no-pager -q -o json -u 'arsonist-stack@acc:*' --since "@$t0" | host_py events >"$work/up.events"
    check_events order "$work/up.events" "$t1"
    # Addresses: fixed ones where the file says, the lowest free blocks otherwise.
    local addrs
    addrs=$(awk '$1 ~ /^acc:/ {print $1, $5}' "$work/ps.txt")
    echo "$addrs" >"$work/addresses.txt"
    detail="$addrs"
    check "fixed addresses: fdb $FDB_ADDR, server $SERVER_ADDR, ui $UI_ADDR" \
        test "$(grep -cx "acc:fdb $FDB_ADDR\|acc:server $SERVER_ADDR\|acc:ui $UI_ADDR" <<<"$addrs")" = 3
    local floating
    floating=$(awk '$1 ~ /^acc:(garage|fdb-init|probe)$/ {print $2}' <<<"$addrs" | sort -t. -k4 -n | tr '\n' ' ')
    detail="$floating"
    check "garage and the jobs took the lowest free blocks (.6 .18 .22)" \
        test "$floating" = "172.31.0.6 172.31.0.18 172.31.0.22 "
}

addr_of() { awk -v u="acc:$1" '$1 == u {print $2}' "$work/addresses.txt"; }

test_logs_and_guest() {
    log "logs, identity, files, environment"
    local since server
    since=$(cat "$work/up.since")
    # The services run their probes once ready; take their logs once done.
    wait_log acc server "$since" 'ACC server probes-done' 120 || true
    wait_log acc ui "$since" 'ACC ui probes-done' 120 || true
    server=$(jlog acc server "$since")
    echo "$server" >"$work/server.first.log"
    ars stack logs acc server --since "@$since" >"$work/stack-logs.server.txt" 2>&1 || true
    detail="no ACC lines"
    check "stack logs acc server shows the guest's output" grep -q 'ACC server START' "$work/stack-logs.server.txt"
    ars stack logs acc --since "@$since" >"$work/stack-logs.all.txt" 2>&1 || true
    detail="$(g -c . "$work/stack-logs.all.txt") lines"
    check "stack logs acc marks each line with its unit" \
        grep -q 'arsonist-stack@acc:ui.service' "$work/stack-logs.all.txt"
    check "the guest's standard error reaches the journal" grep -q 'ACC server a line on standard error' <<<"$server"
    local emerg
    emerg=$(journalctl --no-pager -q -o json -u "$(inst acc server)" --since "@$since" |
        python3 -I -c 'import json,sys
for l in sys.stdin:
    e = json.loads(l)
    if "EMERG" in str(e.get("MESSAGE", "")):
        print(e.get("PRIORITY"), e.get("MESSAGE"))')
    detail="$emerg"
    check "a guest line asking for <0> is logged at info priority (6)" \
        grep -q '^6 .*ACC server EMERG' <<<"$emerg"
    detail="$(journalctl --no-pager -q -o cat -p 0..3 -u "$(inst acc server)" --since "@$since" | head -3)"
    check "nothing from the server at priority 0..3" \
        test -z "$(journalctl --no-pager -q -o cat -p 0..3 -u "$(inst acc server)" --since "@$since" | grep 'ACC ')"
    local hosts
    hosts=$(g 'HOSTNAME\|HOSTS' <<<"$server")
    detail="$hosts"
    check "server's hostname is its unit name" grep -q 'ACC server HOSTNAME server$' <<<"$hosts"
    check "server's /etc/hosts maps its own name to its address" \
        grep -Eq "HOSTS $SERVER_ADDR( .*)? server( |$)" <<<"$hosts"
    check "server's /etc/hosts maps fdb" grep -Eq "HOSTS $FDB_ADDR( .*)? fdb( |$)" <<<"$hosts"
    check "server's /etc/hosts maps garage" grep -Eq "HOSTS $(addr_of garage)( .*)? garage( |$)" <<<"$hosts"
    check "server's /etc/hosts names no unlinked unit" \
        test -z "$(grep -E ' (ui|fdb-init|probe)( |$)' <<<"$hosts")"
    local vmjson
    vmjson=$(g VMJSON <<<"$server")
    detail="$vmjson"
    check "vm.json records the stack and unit" grep -q '"stack": "acc".*"unit": "server"' <<<"$vmjson"
    check "vm.json names the pinned server image" grep -q "${PY#*@}" <<<"$vmjson"
    local f
    f=$(g 'FILE /run/secrets/admin_token' <<<"$server")
    detail="$f"
    check "secret file: owner 10001:10001, mode 0400" grep -q 'owner=10001:10001 mode=0400' <<<"$f"
    check "secret file: bound read-only (EROFS on write)" \
        grep -q 'ro=yes writable=no(Read-only file system)' <<<"$f"
    f=$(g 'FILE /etc/acc/settings.conf' <<<"$server")
    detail="$f"
    check "file without mode: host bits 0640, owner 0:0, read-only" \
        grep -q 'owner=0:0 mode=0640 .*ro=yes' <<<"$f"
    f=$(g 'FILE /acc/unit.py' <<<"$server")
    detail="$f"
    check "directory entry: keeps host bits 0644, read-only" \
        grep -q 'owner=0:0 mode=0644 .*ro=yes' <<<"$f"
    detail=$(g ' ENV ' <<<"$server")
    check "env from the stack file" grep -q 'ENV ACC_GREETING=hello from the stack file' <<<"$server"
    check "env_files read and trimmed" grep -q 'ENV ACC_TOKEN=acc-env-token$' <<<"$server"
    f=$(g 'VOLUME-ROOT' <<<"$server")
    detail="$f"
    check "volume root: owner 10001:10001, mode 0700" grep -q 'owner=10001:10001 mode=0700' <<<"$f"
    detail=$(g ' VOLUME ' <<<"$server")
    check "server-state is new: one boot recorded" grep -q 'boots=1 ' <<<"$server"
    probe_results "$server" "server"
    local ui
    ui=$(jlog acc ui "$since")
    echo "$ui" >"$work/ui.first.log"
    hosts=$(g HOSTS <<<"$ui")
    detail="$hosts"
    check "ui's /etc/hosts maps server" grep -Eq "HOSTS $SERVER_ADDR( .*)? server( |$)" <<<"$hosts"
    check "ui's /etc/hosts maps the link's name ci.example.org" \
        grep -Eq "HOSTS $SERVER_ADDR( .*)? ci\.example\.org( |$)" <<<"$hosts"
    probe_results "$ui" "ui"
    local init
    init=$(jlog acc fdb-init "$since")
    echo "$init" >"$work/fdb-init.first.log"
    detail=$(g 'ACC fdb-init' <<<"$init")
    check "fdb-init configured a new database" grep -q 'ACC fdb-init CONFIGURE' <<<"$init"
    check "fdb-init set acc-key" grep -q 'ACC fdb-init KEY .*first-' <<<"$init"
    grep -o 'first-[0-9]*' <<<"$init" | head -1 >"$work/fdb-key.txt" || true
    local upstream
    for upstream in fdb garage; do
        detail=$(jlog acc "$upstream" "$since" | tail -5)
        check "$upstream, from its upstream image, became ready" \
            grep -q "acc:$upstream: ready" <<<"$(jlog acc "$upstream" "$since")"
    done
}

test_jails() {
    log "jails and the host side"
    local unit root
    for unit in fdb garage server ui; do
        root="$state/stacks/acc/jail/firecracker/$unit/root"
        detail="$(ls -la "$root" 2>&1 | head -20 || true)"
        check "acc:$unit's jail holds no initramfs once running" \
            sh -c "test -d '$root' && ! test -e '$root/initrd.cpio'"
    done
    local taps
    taps=$(in_host ip -o link show | awk -F': ' '{print $2}' | cut -d@ -f1 | grep '^arsvc' || true)
    echo "$taps" >"$work/taps.txt"
    local tap
    for tap in $taps; do
        detail=$(in_host cat "/proc/sys/net/ipv6/conf/$tap/disable_ipv6")
        check "$tap has IPv6 disabled" test "$detail" = 1
    done
    in_host nft list tables >"$work/nft-tables.txt"
    detail=$(cat "$work/nft-tables.txt")
    check "the stack tables are loaded (ip and ip6 arsonist_stacks)" \
        sh -c "grep -q 'table ip arsonist_stacks' '$work/nft-tables.txt' && grep -q 'table ip6 arsonist_stacks' '$work/nft-tables.txt'"
    in_host nft list ruleset >"$work/ruleset.nft"
}

# client_probe DESCRIPTION WANT PROTO HOST PORT [options]
client_probe() {
    local what=$1 want=$2 out
    shift 2
    if [ "$mode" = confined ]; then
        out=$(ip netns exec "$CLIENT_NS" python3 -I "$here/netns-probe.py" connect "$@")
    elif [ -n "${ACC_CLIENT:-}" ]; then
        out=$($ACC_CLIENT python3 - connect "$@" <"$here/netns-probe.py")
    else
        skip "$what" "no outside client (set ACC_CLIENT)"
        return
    fi
    if [ "$out" = "$want" ]; then pass "$what: $out"; else fail "$what" "got '$out', want '$want'"; fi
}

test_outside() {
    log "published ports from outside"
    local client=12.0.2.2
    [ "$mode" = confined ] || client=${ACC_CLIENT_ADDR:-?}
    client_probe "client -> host:80/tcp -> server, client address kept" "server saw $client" tcp "$HOST_ADDR" 80
    client_probe "client -> host:8433/tcp -> server" "server saw $client" tcp "$HOST_ADDR" 8433
    client_probe "client -> host:4433/udp -> server" "server saw $client" udp "$HOST_ADDR" 4433
    client_probe "client -> host:4434/udp -> server" "server saw $client" udp "$HOST_ADDR" 4434
    client_probe "client -> host:443/tcp -> ui" "ui saw $client" tcp "$HOST_ADDR" 443
    client_probe "client -> host:3900 (not published: the host itself refuses)" "REFUSED" tcp "$HOST_ADDR" 3900
    [ "$mode" = confined ] || return 0
    client_probe "control: client -> host:7000 (a host listener)" "host saw $client" tcp "$HOST_ADDR" 7000
    client_probe "client -> server's guest address:80" "BLOCKED" tcp "$SERVER_ADDR" 80
    client_probe "client -> fdb's guest address:4500" "BLOCKED" tcp "$FDB_ADDR" 4500
    # A unit's address as the source an outsider puts on the uplink; the
    # builder's is tried while the builder runs.
    local source
    for source in "$FDB_ADDR"; do
        inbound_spoof "$source"
    done
    local control
    for dest in 10.9.9.9 169.254.9.9 192.0.0.9 11.0.0.2; do
        control=$(in_host python3 -I "$here/netns-probe.py" connect tcp "$dest" 7777)
        detail="$control"
        check "control: the host reaches $dest:7777" test "$control" = "inet saw 11.0.0.1"
    done
}

# inbound_spoof SOURCE: a datagram to a published port from the internet
# under SOURCE, which must not reach the server.
inbound_spoof() {
    local source=$1 before after out
    ip netns exec "$INET_NS" ip addr add "$source/32" dev lo
    before=$(journalctl --no-pager -q -o cat -u "$(inst acc server)" | grep -c "udp 4433 from $source" || true)
    out=$(ip netns exec "$INET_NS" python3 -I "$here/netns-probe.py" connect udp "$HOST_ADDR" 4433 --source "$source")
    sleep 1
    after=$(journalctl --no-pager -q -o cat -u "$(inst acc server)" | grep -c "udp 4433 from $source" || true)
    ip netns exec "$INET_NS" ip addr del "$source/32" dev lo
    if [ "$out" = BLOCKED ] && [ "$before" = "$after" ]; then
        pass "internet as $source -> host:4433/udp: dropped before the server"
    else
        fail "internet as $source -> host:4433/udp" "$out, server logged $((after - before))"
    fi
}

test_builder_and_units() {
    log "the builder (a sandbox run) and the probe job"
    local garage tap_host probe_addr
    garage=$(addr_of garage)
    probe_addr=$(addr_of probe)
    tap_host=$(python3 -I -c "import ipaddress,sys; print(ipaddress.ip_address(sys.argv[1]) - 1)" "$probe_addr")
    write_builder_plan "$garage"
    write_probe_plan "$garage" "$tap_host"
    local g=$stackdir/guest
    in_host_job "$bin" --config "$config" run --direct --image "$PY" --network egress --memory-mib 512 \
        --file "$g/unit.py:/acc/unit.py" --file "$g/netns-probe.py:/acc/netns-probe.py" \
        --file "$g/plan.builder:/acc/plan.builder" \
        -- python3 /acc/unit.py run builder /acc/plan.builder >"$work/builder.log" 2>&1 &
    local builder=$!
    local deadline=$((SECONDS + 180))
    until grep -q 'builder-probes-done' "$work/builder.log" || ((SECONDS > deadline)); do
        kill -0 "$builder" 2>/dev/null || break
        sleep 1
    done
    detail=$(tail -5 "$work/builder.log")
    check "the builder ran its probes" grep -q 'builder-probes-done' "$work/builder.log"
    [ "$mode" = confined ] && inbound_spoof 172.30.0.2
    local since out
    since=$(now)
    local inet_before=0
    [ "$mode" = confined ] && inet_before=$(grep -c 'udp 7778' "$work/inet.log" || true)
    ars stack restart acc probe
    if wait_log acc probe "$since" 'acc:probe: exiting' 120; then
        out=$(jlog acc probe "$since")
        echo "$out" >"$work/probe.log"
        probe_results "$out" "probe job"
    else
        fail "probe job" "did not finish; $(jlog acc probe "$since" | tail -3)"
    fi
    if [ "$mode" = confined ]; then
        local inet_after
        inet_after=$(grep -c 'udp 7778' "$work/inet.log" || true)
        detail="$(g 'udp 7778' "$work/inet.log" | tail -3)"
        check "no spoofed datagram from a unit reached the internet" test "$inet_before" = "$inet_after"
    fi
    # The builder listens until the probe job is done; a stop request
    # ends the run.
    kill -TERM "$builder" 2>/dev/null || true
    wait "$builder" || true
    detail=$(grep -c 'from 172.31' "$work/builder.log" || true)
    check "nothing from a unit reached the builder's listeners" \
        sh -c "! grep -q 'builder [a-z]* 2222 from 172.31' '$work/builder.log'"
    probe_results "$(cat "$work/builder.log")" "builder"
    local server_log
    server_log=$(jlog acc server "$(cat "$work/up.since")")
    detail=$(g 'udp 443[34] from' <<<"$server_log" | sort | uniq -c)
    check "the server never heard ui on 4433/udp or the probe job on 4434/udp" \
        sh -c "! grep -q 'udp 4433 from $UI_ADDR\|udp 4434 from $probe_addr'" <<<"$server_log"
}

volume_history() { g ' VOLUME /var/lib/cicada ' | tail -1 | sed 's/.*history=//'; }

test_volumes() {
    log "volumes"
    local since before after hist1 hist2 key
    ars stack volume ls acc | tee "$work/volumes.txt"
    detail=$(cat "$work/volumes.txt")
    check "stack volume ls lists every volume, held while running" \
        sh -c "grep -E '^server-state .*yes' '$work/volumes.txt' >/dev/null && grep -c -E '^(fdb-data|garage-meta|garage-data|server-state) ' '$work/volumes.txt' | grep -qx 4"
    if ars stack volume export acc server-state -o "$work/refused.img" 2>"$work/export-running.err"; then
        fail "stack volume export while running" "it exported"
    else
        pass "stack volume export while running is refused: $(tail -1 "$work/export-running.err")"
    fi
    hist1=$(volume_history <"$work/server.first.log")
    since=$(now)
    ars stack restart acc server
    wait_state acc server 120 active || true
    wait_log acc server "$since" ' VOLUME ' 60 || true
    hist2=$(jlog acc server "$since" | volume_history)
    detail="before $hist1, after $hist2"
    check "server-state persists across stack restart" sh -c "case '$hist2' in '$hist1',*) true ;; *) false ;; esac"
    # FoundationDB's data across a restart of fdb, read by rerunning the job.
    key=$(cat "$work/fdb-key.txt")
    since=$(now)
    ars stack restart acc fdb
    wait_state acc fdb 180 active || true
    ars stack restart acc fdb-init
    wait_log acc fdb-init "$since" 'acc:fdb-init: exiting' 240 || true
    out=$(jlog acc fdb-init "$since")
    echo "$out" >"$work/fdb-init.restart.log"
    detail=$(g 'ACC fdb-init' <<<"$out")
    check "fdb-data persists across stack restart: the job reads $key" grep -q "KEY .*$key" <<<"$out"
    check "the restarted database was not configured again" sh -c "! grep -q CONFIGURE" <<<"$out"
    wait_state acc server 180 active || true

    log "a digest change through stack up"
    ars_pull stack pull -f "$stackdir/acc-next.toml"
    since=$(now)
    hist1=$(jlog acc server "$(cat "$work/up.since")" | volume_history)
    ars stack up -f "$stackdir/acc-next.toml" --wait 2>&1 | tee "$work/up-next.log" || fail "stack up acc-next --wait" "failed"
    detail=$(g -i 'restarting\|leaving' "$work/up-next.log")
    check "stack up restarts only the changed service" \
        sh -c "grep -q 'restarting server' '$work/up-next.log' && grep -q 'leaving running fdb, garage, ui' '$work/up-next.log'"
    out=$(jlog acc server "$since")
    hist2=$(volume_history <<<"$out")
    detail="before $hist1, after $hist2; $(grep VMJSON <<<"$out")"
    check "the server boots the new digest" grep -q "${PY_NEXT#*@}" <<<"$(grep VMJSON <<<"$out")"
    check "server-state persists across the digest change" sh -c "case '$hist2' in '$hist1',*) true ;; *) false ;; esac"
    ars stack ps acc | tee "$work/ps-next.txt"

    log "stop, export, import, start"
    local t0 t1 elapsed
    since=$(now)
    t0=$(date +%s.%N)
    ars stack stop acc server
    t1=$(date +%s.%N)
    elapsed=$(python3 -I -c "import sys; print(round(float(sys.argv[2]) - float(sys.argv[1]), 1))" "$t0" "$t1")
    # journald may take the supervisor's last lines after systemd's stop.
    wait_log acc server "$since" 'acc:server: exiting' 10 || true
    out=$(jlog acc server "$since")
    echo "$out" >"$work/server.stop.log"
    detail="$(g -E 'SIGTERM|exiting|stopping' <<<"$out")"
    check "graceful stop: the process got SIGTERM" grep -q 'ACC server SIGTERM exiting by the signal' <<<"$out"
    check "graceful stop: stack run exits 143" grep -q 'acc:server: exiting 143' <<<"$out"
    detail="took ${elapsed}s"
    check "graceful stop within stop_timeout_secs (20)" python3 -I -c "import sys; sys.exit(not float(sys.argv[1]) < 20)" "$elapsed"
    detail="$(unit_prop acc server ActiveState) $(unit_prop acc server Result) $(unit_prop acc server ExecMainStatus)"
    check "exit 143 counts as success: inactive, Result=success" \
        test "$(unit_prop acc server ActiveState)/$(unit_prop acc server Result)" = inactive/success
    ars stack volume export acc server-state -o "$work/server-state.img"
    ars stack volume export acc server-state | sha256sum | cut -d' ' -f1 >"$work/export-pipe.sha"
    detail="file $(sha256sum <"$work/server-state.img" | cut -d' ' -f1), pipe $(cat "$work/export-pipe.sha")"
    check "export to a file (sparse) and to a pipe give the same image" \
        test "$(sha256sum <"$work/server-state.img" | cut -d' ' -f1)" = "$(cat "$work/export-pipe.sha")"
    detail="$(du -k --apparent-size "$work/server-state.img" | cut -f1)K apparent, $(du -k "$work/server-state.img" | cut -f1)K on disk"
    check "the exported file is sparse" \
        test "$(du -k "$work/server-state.img" | cut -f1)" -lt "$(du -k --apparent-size "$work/server-state.img" | cut -f1)"
    hist1=$(volume_history <<<"$(jlog acc server "$(cat "$work/up.since")")")
    since=$(now)
    ars stack start acc server
    wait_log acc server "$since" ' VOLUME ' 120 || true
    local extra
    extra=$(jlog acc server "$since" | volume_history)
    ars stack stop acc server
    ars stack volume import acc server-state -i "$work/server-state.img"
    detail=$(stat -c '%a %U' "$state/stacks/acc/volumes/server-state.img")
    check "the imported volume is mode 0600, root's" test "$detail" = "600 root"
    since=$(now)
    ars stack start acc server
    wait_log acc server "$since" ' VOLUME ' 120 || true
    hist2=$(jlog acc server "$since" | volume_history)
    detail="exported $hist1; booted after export $extra; after import $hist2"
    check "import restores the exported contents" \
        sh -c "case '$hist2' in '$hist1',*) true ;; *) false ;; esac"
    check "the boot between export and import is gone" \
        test -n "$extra" -a "${extra##*,}" != "${hist1##*,}" -a "${hist2#*"${extra##*,}"}" = "$hist2"
    wait_state acc server 60 active || true
}

test_stops() {
    log "forced stops"
    ars_pull stack pull -f "$stackdir/accx.toml"
    local since t0 t1 elapsed out
    since=$(now)
    ars stack up -f "$stackdir/accx.toml" --wait stubborn holder 2>&1 | tee "$work/up-accx.log" ||
        fail "stack up accx stubborn holder" "failed"
    # Without `ready` a service is ready once its VM runs, which may be
    # before its process ignores SIGTERM.
    wait_log accx stubborn "$since" 'ACC stubborn up' 60
    since=$(now)
    t0=$(date +%s.%N)
    ars stack stop accx stubborn
    t1=$(date +%s.%N)
    elapsed=$(python3 -I -c "import sys; print(round(float(sys.argv[2]) - float(sys.argv[1]), 1))" "$t0" "$t1")
    wait_log accx stubborn "$since" 'accx:stubborn: exiting' 10 || true
    out=$(jlog accx stubborn "$since")
    echo "$out" >"$work/stubborn.stop.log"
    detail="$(g -E 'SIGTERM|forcing|exiting' <<<"$out")"
    check "a process that ignores SIGTERM got it" grep -q 'ACC stubborn SIGTERM ignored' <<<"$out"
    check "forced off at stop_timeout_secs: exits 137" \
        sh -c "grep -q 'forcing the VM off' && true" <<<"$out"
    check "stack run exits 137 after forcing" grep -q 'accx:stubborn: exiting 137' <<<"$out"
    detail="took ${elapsed}s"
    check "the forced stop came after stop_timeout_secs (6) and well before systemd's own (36)" \
        python3 -I -c "import sys; t = float(sys.argv[1]); sys.exit(not 6 <= t < 20)" "$elapsed"
    detail="$(unit_prop accx stubborn ActiveState) $(unit_prop accx stubborn Result) $(unit_prop accx stubborn ExecMainStatus)"
    check "a forced stop is a failure (137)" \
        test "$(unit_prop accx stubborn Result)/$(unit_prop accx stubborn ExecMainStatus)" = exit-code/137
    systemctl reset-failed "$(inst accx stubborn)" || true

    since=$(now)
    ars stack start accx stubborn
    wait_log accx stubborn "$since" 'ACC stubborn up' 120
    since=$(now)
    t0=$(date +%s.%N)
    systemctl stop --no-block "$(inst accx stubborn)"
    sleep 1
    systemctl kill --kill-whom=main --signal=SIGTERM "$(inst accx stubborn)"
    wait_state accx stubborn 60 inactive failed || true
    t1=$(date +%s.%N)
    elapsed=$(python3 -I -c "import sys; print(round(float(sys.argv[2]) - float(sys.argv[1]), 1))" "$t0" "$t1")
    out=$(jlog accx stubborn "$since")
    echo "$out" >"$work/stubborn.second.log"
    detail="took ${elapsed}s; $(grep -E 'second|forcing|exiting' <<<"$out" | tr '\n' ';')"
    check "a second stop signal forces the VM off at once" \
        sh -c "grep -q 'second stop signal' && true" <<<"$out"
    check "the second signal stopped it before stop_timeout_secs (6)" \
        python3 -I -c "import sys; sys.exit(not float(sys.argv[1]) < 5)" "$elapsed"
    systemctl reset-failed "$(inst accx stubborn)" || true
}

# firecracker_of STACK UNIT: the Firecracker process in the unit's cgroup.
firecracker_of() {
    local p
    for p in $(cat "/sys/fs/cgroup$(unit_prop "$1" "$2" ControlGroup)/cgroup.procs"); do
        if [ "$(cat "/proc/$p/comm" 2>/dev/null)" = firecracker ]; then
            echo "$p"
            return
        fi
    done
}

# measure_lock_window RUNLOCK PID UNIT, measure_taker IMAGE PID HOLDER
# TAKER JAIL, measure_held_lock RUNLOCK PID HOLDER TAKER JAIL IMAGE
# BOOT_ID: see stack-acceptance-host.py.
measure_lock_window() { host_py lock-window "$@"; }
measure_taker() { host_py taker "$@"; }
measure_held_lock() { host_py held-lock "$@"; }

start_holder() {
    ars stack stop accx taker
    # A manual start each time: systemd's own restart delay grows.
    systemctl reset-failed "$(inst accx holder)" "$(inst accx taker)" 2>/dev/null || true
    ars stack start accx holder
    wait_state accx holder 120 active
    sleep 3
}

# Decision (a): a supervisor killed outright leaves its Firecracker to
# systemd. Its run lock must outlive that Firecracker, and neither another
# unit nor a second supervisor of its own may take the volume they share
# until the Firecracker is gone.
test_supervisor_kill() {
    log "decision (a): SIGKILL a supervisor that holds a shared volume"
    local fc out run since runlock image jail
    runlock=$state/stacks/accx/units/holder/run.lock
    image=$state/stacks/accx/volumes/shared.img
    jail=$state/stacks/accx/jail/firecracker/taker/root
    : >"$work/decision-a.txt"
    for run in 1 2 3; do
        start_holder
        fc=$(firecracker_of accx holder)
        measure_lock_window "$runlock" "$fc" "$(inst accx holder)" | tee -a "$work/decision-a.txt"
        wait_state accx holder 30 activating failed inactive || true
    done
    for run in 1 2 3; do
        start_holder
        fc=$(firecracker_of accx holder)
        since=$(now)
        measure_taker "$image" "$fc" "$(inst accx holder)" "$(inst accx taker)" "$jail" |
            tee -a "$work/decision-a.txt"
        wait_log accx taker "$since" '^ACC taker attached\|accx:taker: exiting' 60 || true
        jlog accx taker "$since" >"$work/taker.$run.log"
    done
    detail=$(g -c '^ACC taker attached' "$work"/taker.[123].log | tr '\n' ' ')
    check "taker booted on the volume once holder's supervisor was killed, every run" \
        test "$(cat "$work"/taker.[123].log | g -c '^ACC taker attached')" -eq 3
    while read -r line; do finding "decision (a): ${line#[AB] }"; done < <(grep '^[AB] ' "$work/decision-a.txt")
    detail=$(g 'standard input' "$work/decision-a.txt" | tr '\n' ';')
    check "lock lifetime: Firecracker's standard input is the unit's run lock, every run" \
        test "$(g -c 'its standard input is the run lock: True' "$work/decision-a.txt")" -eq 3
    detail=$(g 'run lock free after' "$work/decision-a.txt" | tr '\n' ';')
    check "lock lifetime: the killed supervisor's run lock freed only once its Firecracker was gone, every run" \
        test "$(g -c 'firecracker alive when the run lock freed: False' "$work/decision-a.txt")" -eq 3
    detail=$(g '^B ' "$work/decision-a.txt" | tr '\n' ';')
    check "lock lifetime: taker attached the shared volume only once holder's Firecracker was gone, every run" \
        test "$(g -c "taker attached the volume while holder's Firecracker ran: False" "$work/decision-a.txt")" -eq 3
    detail=$(cat "$work"/taker.[123].log | g -m1 'waiting for the VM of an earlier boot')
    [ -n "$detail" ] || detail="no: the VM of holder was gone before taker looked"
    finding "lock lifetime: taker waited for the VM of holder: $detail"

    log "lock lifetime: the run lock held past its Firecracker"
    start_holder
    fc=$(firecracker_of accx holder)
    since=$(now)
    measure_held_lock "$runlock" "$fc" "$(inst accx holder)" "$(inst accx taker)" "$jail" "$image" \
        "$state/stacks/accx/units/holder/boot.id" | tee "$work/held-lock.txt"
    wait_log accx taker "$since" '^ACC taker attached' 30 || true
    while read -r line; do finding "held lock: ${line#C }"; done < <(grep '^C' "$work/held-lock.txt")
    detail=$(g '^C' "$work/held-lock.txt" | tr '\n' ';')
    check "held lock: the copy of Firecracker's standard input holds the run lock once Firecracker is gone" \
        grep -q 'the run lock still held, by the copy alone: True' "$work/held-lock.txt"
    check "held lock: for 10 s neither did taker attach the volume nor holder boot again" \
        grep -q 'taker attached: False, holder booted again: False' "$work/held-lock.txt"
    out=$(jlog accx holder "$since")
    echo "$out" >"$work/holder.held.log"
    detail=$(g -m1 'earlier one still runs\|booting' <<<"$out")
    check "held lock: holder's second supervisor refused to start while its earlier VM's lock was held" \
        grep -q "another \`stack run accx:holder\` supervises this unit, or the VM of an earlier one still runs" <<<"$out"
    check "held lock: holder never booted while it was held" test -z "$(g 'accx:holder: booting' <<<"$out")"
    out=$(jlog accx taker "$since")
    echo "$out" >"$work/taker.held.log"
    detail=$(g -m1 'waiting for the VM\|^ACC taker attached' <<<"$out")
    check "held lock: taker waited for the VM of holder's earlier boot" \
        grep -q 'accx:taker: waiting for the VM of an earlier boot of accx:holder to stop writing volume shared' <<<"$out"
    detail=$(g 'once the copy let go' "$work/held-lock.txt")
    check "held lock: taker attached the volume once the lock was let go" \
        grep -q 'once the copy let go, taker attached: True' "$work/held-lock.txt"
    detail=
    ars stack stop accx taker holder || true
    systemctl reset-failed "$(inst accx taker)" "$(inst accx holder)" 2>/dev/null || true
}

# Decision (b): a service stopped for not being ready and a process that
# exits 69 by itself.
test_exit_69() {
    log "decision (b): exit 69, not ready in time and by the guest's own choice"
    local since out
    since=$(now)
    if ars stack up -f "$stackdir/accx.toml" --wait notready waiter >"$work/up-notready.log" 2>&1; then
        fail "stack up --wait with a service that never becomes ready" "it succeeded"
    else
        detail=$(tail -1 "$work/up-notready.log")
        check "stack up --wait fails when a service is not ready" grep -q 'notready' <<<"$detail"
    fi
    wait_log accx waiter "$since" 'accx:waiter: booting' 30 || true
    local ready_at booted_at
    ready_at=$(jlog accx notready "$since" | g -c 'accx:notready: ready')
    booted_at=$(jlog accx waiter "$since" | g -c 'accx:waiter: booting')
    detail="notready ready ${ready_at}x, waiter (after = [notready]) booted ${booted_at}x"
    check "after gate: waiter does not boot while notready fails to become ready" \
        test "$ready_at" -eq 0 -a "$booted_at" -eq 0
    out=$(jlog accx waiter "$since")
    detail=$(tail -3 <<<"$out" | tr '\n' ';')
    check "after gate: waiter logs that it waits for notready" \
        grep -q 'accx:waiter: waiting to boot until accx:notready to be ready' <<<"$out"
    ars stack start accx exit69
    wait_log accx notready "$since" 'accx:notready: exiting' 90 || true
    wait_log accx exit69 "$since" 'accx:exit69: exiting' 90 || true
    sleep 1
    local unit exited
    for unit in notready exit69; do
        out=$(jlog accx "$unit" "$since")
        echo "$out" >"$work/$unit.log"
        exited=$(g -m1 'Main process exited' <<<"$out")
        detail="$exited"
        check "decision (b): $unit's supervisor exits 69, a failure to systemd" grep -q 'status=69' <<<"$exited"
        finding "decision (b): $unit: ${exited#*: }; journal: $(g -E 'not ready|exiting|ACC ' <<<"$out" | head -3 | tr '\n' ';')"
    done
    detail=$(g 'not ready in time' "$work/exit69.log")
    check "decision (b): only the journal tells them apart: exit69 never logs 'not ready in time'" \
        test -z "$detail"
    detail=$(g 'not ready in time' "$work/notready.log")
    check "decision (b): notready logs 'not ready in time' before exiting 69" test -n "$detail"
    ars stack stop accx waiter notready exit69 || true
    systemctl reset-failed "$(inst accx notready)" "$(inst accx exit69)" "$(inst accx waiter)" 2>/dev/null || true
}

# The after gate holds a unit whose after list names a service that is not
# ready even when its start skips systemd's ordering, and a stop request
# ends the wait.
test_after_gate() {
    log "after gate: a start that ignores dependencies still waits for them"
    local since out booted
    since=$(now)
    systemctl start --no-block --job-mode=ignore-dependencies "$(inst accx waiter)"
    wait_log accx waiter "$since" 'accx:waiter: waiting to boot\|accx:waiter: booting' 60 || true
    sleep 3
    out=$(jlog accx waiter "$since")
    detail=$(g -m1 'waiting to boot\|booting' <<<"$out")
    check "after gate: started ignoring dependencies, waiter waits for notready" \
        grep -q 'accx:waiter: waiting to boot until accx:notready to be ready' <<<"$out"
    booted=$(g -c 'accx:waiter: booting' <<<"$out")
    detail="waiter booted ${booted}x"
    check "after gate: waiter does not boot while notready is inactive" test "$booted" -eq 0
    ars stack stop accx waiter || true
    wait_log accx waiter "$since" 'accx:waiter: stopped before it booted' 10 || true
    out=$(jlog accx waiter "$since")
    detail=$(tail -3 <<<"$out" | tr '\n' ';')
    check "after gate: a stop request ends the wait" \
        grep -q 'accx:waiter: stopped before it booted' <<<"$out"
    systemctl reset-failed "$(inst accx waiter)" 2>/dev/null || true
}

# jevents STACK SINCE UNIT...: "UNIT EPOCH MESSAGE" for each journal line of
# the units since SINCE, systemd's own about them included.
jevents() {
    local stack=$1 since=$2 u args=()
    shift 2
    for u in "$@"; do args+=(-u "$(inst "$stack" "$u")"); done
    journalctl --no-pager -q -o json "${args[@]}" --since "@$since" | host_py events
}

# verdicts FILE: the lines "PASS WHAT", "FAIL WHAT :: DETAIL" and "NOTE TEXT"
# a check script wrote, as results.
verdicts() {
    local verdict rest
    while read -r verdict rest; do
        case "$verdict" in
        PASS) pass "$rest" ;;
        FAIL) fail "${rest%% :: *}" "${rest#* :: }" ;;
        NOTE) finding "$rest" ;;
        esac
    done <"$1"
}

# check_events CHECK EVENTS [ARG...]: stack-acceptance-host.py's CHECK over
# the events jevents wrote to EVENTS, as results.
check_events() {
    host_py check "$@" >"$2.verdicts"
    verdicts "$2.verdicts"
}

# A ready command attempt that hangs is killed after attempt_secs and the
# next one starts, until one succeeds or timeout_secs runs out. gated,
# started ignoring its dependencies before slowready is even started,
# boots only once slowready is ready.
test_ready_attempts() {
    log "ready attempts, and the after gate until a service is ready"
    local since
    since=$(now)
    systemctl start --no-block --job-mode=ignore-dependencies "$(inst accx gated)"
    wait_log accx gated "$since" 'accx:gated: waiting to boot\|accx:gated: booting' 60 || true
    sleep 2
    ars stack start accx slowready
    wait_log accx slowready "$since" '^ACC slowready HUNG-LEFT\|accx:slowready: exiting' 120 || true
    wait_log accx gated "$since" 'accx:gated: booting' 10 || true
    jevents accx "$since" slowready gated >"$work/slowready.events"
    check_events slowready "$work/slowready.events"

    since=$(now)
    ars stack start accx hung
    wait_log accx hung "$since" 'accx:hung: exiting' 60 || true
    jevents accx "$since" hung >"$work/hung.events"
    check_events hung "$work/hung.events"
    ars stack stop accx gated slowready hung || true
    systemctl reset-failed "$(inst accx gated)" "$(inst accx slowready)" "$(inst accx hung)" 2>/dev/null || true
}

# How far a guest's clock is behind the journal's, from the last line it
# said its time on.
clock_behind() {
    journalctl --no-pager -q -o short-unix -u "$(inst accx clock)" --since "@$1" |
        awk '/ACC clock at [0-9]/ { behind = $1 - $NF } END { printf "%.3f", behind }'
}

test_clock() {
    log "clock: a guest's clock set wrong comes back to the host's"
    local since behind
    since=$(now)
    ars stack start accx clock
    wait_log accx clock "$since" '^ACC clock at [0-9]' 60 || true
    behind=$(clock_behind "$since")
    detail="$behind s behind"
    check "the guest's clock is an hour behind" awk "BEGIN { exit !($behind > 3590) }"
    # Init compares the clocks every minute.
    wait_log accx clock "$since" 'moved the clock by 3[56][0-9][0-9][.][0-9]* s' 75 || true
    sleep 3
    behind=$(clock_behind "$since")
    detail="$behind s behind"
    # [spec:ars:req:stack.clock/test/e2e]
    check "a minute later it is back at the host's" awk "BEGIN { exit !($behind < 0.5 && $behind > -0.5) }"
    ars stack stop accx clock || true
}

# sandbox_run NAME ARG...: `arsonist run --direct` of the python image
# with ARG as its command; prints its exit status and seconds taken, and
# keeps its output in $work/run-NAME.out and .err.
sandbox_run() {
    local name=$1 t0 t1 rc=0
    shift
    t0=$(now)
    in_host "$bin" --config "$config" run --direct --image "$PY" --network none --memory-mib 256 -- "$@" \
        >"$work/run-$name.out" 2>"$work/run-$name.err" </dev/null || rc=$?
    t1=$(now)
    echo "$rc $(python3 -I -c 'import sys; print(f"{float(sys.argv[2]) - float(sys.argv[1]):.2f}")' "$t0" "$t1")"
}

# A process that never starts fails a sandbox run or a stack unit as a
# shell would report it, at once.
test_unreported_exits() {
    log "unreported exits: a command that cannot start"
    local rc secs true_secs nocmd noexec exit3
    read -r rc true_secs < <(sandbox_run true true)
    detail="exit $rc, $(tail -2 "$work/run-true.err" | tr '\n' ';')"
    check "sandbox run of true exits 0 (${true_secs}s)" test "$rc" = 0
    read -r rc secs < <(sandbox_run exit3 sh -c 'exit 3')
    detail="exit $rc"
    check "sandbox run that exits 3 exits 3 (${secs}s)" test "$rc" = 3
    read -r rc secs < <(sandbox_run nocmd no-such-command --flag)
    nocmd="exit $rc in ${secs}s; stderr: $(tr '\n' ';' <"$work/run-nocmd.err")"
    finding "sandbox run of a command not on PATH: $nocmd"
    detail=$nocmd
    check "sandbox run of a command not on PATH exits 127" test "$rc" = 127
    check "sandbox run of a command not on PATH gives the reason on stderr" \
        grep -q "arsonist init: no-such-command is not on the image's PATH" "$work/run-nocmd.err"
    check "sandbox run of a command not on PATH fails promptly, within 5 s of a run of true" \
        python3 -I -c 'import sys; sys.exit(not float(sys.argv[1]) < float(sys.argv[2]) + 5)' "$secs" "$true_secs"
    read -r rc secs < <(sandbox_run noexec /etc/passwd)
    noexec="exit $rc in ${secs}s; stderr: $(tr '\n' ';' <"$work/run-noexec.err")"
    finding "sandbox run of a file that is not executable: $noexec"
    detail=$noexec
    check "sandbox run of a file that is not executable exits 126, saying why" \
        sh -c "test '$rc' = 126 && grep -q 'arsonist init: starting /etc/passwd' '$work/run-noexec.err'"

    local since out
    since=$(now)
    ars stack start accx nocmd
    wait_log accx nocmd "$since" 'accx:nocmd: exiting' 60 || true
    sleep 1
    jevents accx "$since" nocmd >"$work/nocmd.events"
    check_events nocmd "$work/nocmd.events"
    detail="$(unit_prop accx nocmd Result) $(unit_prop accx nocmd ExecMainStatus)"
    check "stack job whose command is not on PATH is a failure to systemd (exit-code 127)" \
        test "$detail" = "exit-code 127"
    systemctl reset-failed "$(inst accx nocmd)" 2>/dev/null || true
}

# After the process exits, init stops what it left and resets the VM as
# soon as nothing is left, waiting the 2 s grace only for a process that
# outlives SIGTERM.
test_wind_down() {
    log "wind-down: no fixed 2 s after the process exits"
    local since rc secs true_secs
    since=$(now)
    ars stack start accx quick lingering
    wait_log accx quick "$since" 'accx:quick: exiting' 60 || true
    wait_log accx lingering "$since" 'accx:lingering: exiting' 60 || true
    jevents accx "$since" quick lingering >"$work/wind-down.events"
    check_events wind-down "$work/wind-down.events"
    read -r rc true_secs < <(sandbox_run true2 true)
    read -r rc secs < <(sandbox_run lingering sh -c "(trap '' TERM; exec sleep 600) </dev/null >/dev/null 2>&1 & exit 0")
    detail="exit $rc"
    check "sandbox run leaving a process that ignores SIGTERM exits 0" test "$rc" = 0
    finding "wind-down: sandbox run of true ${true_secs}s; leaving a process that ignores SIGTERM ${secs}s"
    detail="true ${true_secs}s, lingering ${secs}s"
    check "wind-down: a sandbox run pays the 2 s grace only when a process is left" \
        python3 -I -c 'import sys; d = float(sys.argv[1]) - float(sys.argv[2]); sys.exit(not 1.5 <= d < 3.5)' \
        "$secs" "$true_secs"
    ars stack stop accx quick lingering || true
    systemctl reset-failed "$(inst accx quick)" "$(inst accx lingering)" 2>/dev/null || true
}

# Guest init's own lines reach the journal as text with no priority prefix
# of their own; only the server's deliberate <0> line keeps one.
test_init_lines() {
    log "guest init lines in the journal"
    local since all
    since=$(cat "$work/up.since")
    all=$(journalctl --no-pager -q -o cat -u 'arsonist-stack@*' --since "@$since")
    detail=$(g -m3 -E '^started .* as [a-z0-9-]+$' <<<"$all" | tr '\n' ';')
    check "init's lines reach the journal ('started ... as UNIT')" test -n "$detail"
    detail=$(g -E '^<[0-7]>' <<<"$all" | g -v 'ACC server EMERG' | sort | uniq -c | sort -rn | head -5)
    check "no journal line of a stack unit starts with a literal <N> but the guest's deliberate one" \
        test -z "$detail"
    detail=$(g -m1 '^warning: ready command' <<<"$all")
    check "init's warnings say 'warning:' in words" test -n "$detail"
}

# netns_inodes: the inodes of the harness's network namespaces, those that
# exist, joined by commas.
netns_inodes() {
    [ "$mode" = confined ] || return 0
    local ns
    for ns in "$NS" "$INET_NS" "$CLIENT_NS"; do
        stat -L -c %i "/run/netns/$ns" 2>/dev/null || true
    done | paste -sd, -
}

# harness_processes: every process still running that the harness may
# have started, as stack-acceptance-host.py finds them, by network
# namespace among others: those in $namespaces once they are deleted.
harness_processes() {
    host_py processes "$ACC_ROOT" "$here/netns-probe.py" "${namespaces:-$(netns_inodes)}"
}

# Once the stacks are down, the harness runs nothing but its listeners.
test_leftovers() {
    log "processes left after the tests"
    local listeners left
    listeners="$(cat "$work/inet.pid" 2>/dev/null) $(cat "$work/host.pid" 2>/dev/null)"
    left=$(harness_processes | awk -v keep=" $listeners " 'index(keep, " " $1 " ") == 0')
    detail=$left
    check "after the tests the harness runs nothing but its two listeners" test -z "$left"
}

test_down() {
    log "stack down keeps volumes; --volumes removes them"
    ars stack down accx --volumes
    detail=$(ls "$state/stacks/accx" 2>&1 || true)
    check "stack down accx --volumes removed its volumes" test ! -e "$state/stacks/accx/volumes/shared.img"
    local hist1 since out key
    hist1=$(jlog acc server "$(cat "$work/up.since")" | volume_history)
    key=$(cat "$work/fdb-key.txt")
    ars stack down acc
    detail=$(ls "$state/stacks/acc/volumes" 2>&1 || true)
    check "stack down acc keeps its volumes" test -e "$state/stacks/acc/volumes/server-state.img"
    detail=$(ls /etc/systemd/system | grep 'arsonist-stack@acc' || true)
    check "stack down removed acc's drop-ins" test -z "$detail"
    ars_pull stack pull -f "$stackdir/acc-next.toml"
    since=$(now)
    ars stack up -f "$stackdir/acc-next.toml" --wait >"$work/up-again.log" 2>&1 || fail "stack up after down" "failed"
    out=$(jlog acc server "$since")
    detail="before $hist1, after $(volume_history <<<"$out")"
    check "server-state persists across stack down without --volumes" \
        sh -c "case '$(volume_history <<<"$out")' in '$hist1',*) true ;; *) false ;; esac"
    out=$(jlog acc fdb-init "$since")
    detail=$(g 'ACC fdb-init' <<<"$out")
    check "fdb-data persists across stack down: acc-key is still $key" grep -q "KEY .*$key" <<<"$out"
    ars stack down acc --volumes
    detail=$(ls "$state/stacks" 2>&1 || true)
    check "stack down acc --volumes removed its volumes" test ! -e "$state/stacks/acc/volumes/server-state.img"
}

ACC_TESTS=${ACC_TESTS:-versions test_up test_logs_and_guest test_jails test_outside test_builder_and_units test_volumes test_stops test_supervisor_kill test_exit_69 test_after_gate test_ready_attempts test_clock test_unreported_exits test_wind_down test_init_lines test_down $NET_TESTS test_leftovers}
[ "$ACC_TESTS" != networks ] || ACC_TESTS="versions $NET_TESTS test_leftovers"

# The test running, if any. It runs in the background, since bash would
# run a trap only once a command in the foreground has ended.
test_pid=

# Each test runs in a subshell under errexit, so one that stops short is a
# failure and the rest still run; the tally comes from the results file.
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
    passed=$(grep -c '^PASS' "$results" || true)
    failed=$(grep -c '^FAIL' "$results" || true)
    skipped=$(grep -c '^SKIP' "$results" || true)
    log "$passed passed, $failed failed, $skipped skipped; findings:"
    grep '^NOTE' "$results" || true
    [ "$failed" = 0 ]
}

phase_cleanup() {
    cleaned=1
    log "cleanup"
    # Kept for the check at the end, once the namespaces are gone.
    namespaces=$(netns_inodes)
    local stack
    for stack in acc accx cicada garage fdb; do
        if [ -x "$bin" ] && [ -f "$config" ]; then
            ars stack down "$stack" --volumes 2>/dev/null || true
        fi
    done
    if systemctl cat arsonist-stack-network.service >/dev/null 2>&1; then
        systemctl stop arsonist-stack-network.service || true
        systemctl disable arsonist-stack-network.service 2>/dev/null || true
    fi
    local u
    for u in $(systemctl list-units --all --no-legend --plain 'arsonist-stack*' | awk '{print $1}'); do
        systemctl stop "$u" 2>/dev/null || true
        systemctl reset-failed "$u" 2>/dev/null || true
    done
    rm -f "$unitdir/arsonist-stack@.service" "$unitdir/arsonist-stack-network.service" \
        "$unitdir/multi-user.target.wants/arsonist-stack-network.service"
    find "$unitdir/multi-user.target.wants" -maxdepth 1 -name 'arsonist-stack@*' -delete 2>/dev/null || true
    find "$unitdir" -maxdepth 1 -name 'arsonist-stack@*.service.d' -exec rm -rf {} + 2>/dev/null || true
    rm -f "${dropins[@]}"
    rmdir "$unitdir/arsonist-stack@.service.d" "$unitdir/arsonist-stack-network.service.d" 2>/dev/null || true
    systemctl daemon-reload
    for u in $(systemctl list-units --all --no-legend --plain 'arsonist-stack*' | awk '{print $1}'); do
        systemctl reset-failed "$u" 2>/dev/null || true
    done
    if [ "$mode" = host ] && [ -x "$bin" ]; then
        "$bin" --config "$config" network down 2>/dev/null || true
    fi
    # The listeners, whatever else runs in the namespaces, such as a
    # builder an interrupted test left, and anything else of the harness.
    local pids=() ns f
    for f in "$work/inet.pid" "$work/host.pid"; do
        [ -f "$f" ] && pids+=("$(cat "$f")")
    done
    if [ "$mode" = confined ]; then
        for ns in "$CLIENT_NS" "$INET_NS" "$NS"; do
            ip netns list | grep -q "^$ns\b" && pids+=($(ip netns pids "$ns"))
        done
    fi
    pids+=($(harness_processes | awk '{print $1}'))
    stop_pids "${pids[@]}"
    if [ "$mode" = confined ]; then
        for ns in "$CLIENT_NS" "$INET_NS" "$NS"; do
            if ip netns list | grep -q "^$ns\b"; then ip netns del "$ns"; fi
        done
    fi
    if [ -n "${ACC_SAVE:-}" ] && [ -d "$work" ]; then
        mkdir -p "$ACC_SAVE"
        cp -a "$work/." "$ACC_SAVE/"
    fi
    if [ "$keep" = 0 ]; then
        rm -rf "$ACC_ROOT"
    fi
    local left
    left=$(harness_processes)
    if [ -n "$left" ]; then
        printf 'cleanup: still running:\n%s\n' "$left" >&2
        return 1
    fi
    echo "cleanup: no process of the harness is left"
}

# running PID: whether PID is a process, not yet a zombie.
running() {
    local state
    state=$(sed 's/.*) //' "/proc/$1/stat" 2>/dev/null | cut -d' ' -f1) && [ -n "$state" ] && [ "$state" != Z ]
}

# stop_pids PID...: SIGTERM, then SIGKILL to those still running 15 s on.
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

cleaned=0
on_exit() {
    local code=$?
    if [ "$code" != 0 ] && [ "$keep" = 0 ] && [ "$cleaned" = 0 ] &&
        [[ " ${phases[*]} " == *" cleanup "* ]]; then
        phase_cleanup || true
    fi
    exit "$code"
}

# descendants PID: every process under PID.
descendants() { host_py descendants "$1"; }

# interrupted CODE: stops the test running and all it started, which
# ignore SIGINT as background jobs, then exits CODE, 128 plus the signal,
# so that the EXIT trap does not see 0 and skip the cleanup.
interrupted() {
    trap '' HUP INT TERM
    if [ -n "$test_pid" ]; then
        echo "interrupted; stopping $test_pid, the test running, and all it started" >&2
        # shellcheck disable=SC2046
        stop_pids "$test_pid" $(descendants "$test_pid")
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
