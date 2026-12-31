#!/usr/bin/env bash
# End-to-end acceptance of publishing by TLS server name on real
# Firecracker: a stack shaped like cicada's front, whose ui and relay share
# 443 by server name with certificates of their own, the relay also on
# 8443 (no default there) and 7842/udp, and a server on plain 80/tcp; the
# generated arsonist-publish.service passes each connection on, from the
# client's own address. The proxy is then reloaded, and upgraded to another
# build by `stack up`, while connections sit open, pass data and arrive;
# its new process is made to fail, and the service is restarted and
# stopped in the middle of handoffs; and it is wired again with the
# kernel's reverse-path filter strict. Run it as root on a Linux host with
# /dev/kvm, from a checkout, with arsonist built twice, release and debug,
# and a static arsonist-init:
#
#   cargo build -p arsonist
#   cargo build --release -p arsonist
#   cargo build --release -p arsonist-init --target x86_64-unknown-linux-musl
#   sudo scripts/tls-publish-acceptance.sh [--keep] [--arsonist PATH] [--upgrade PATH] [--init PATH] [PHASE...]
#
# --upgrade names the build the upgrade installs, which must differ from
# --arsonist's; the debug build by default.
#
# PHASE is setup, test or cleanup; all three by default, cleanup also when
# a phase fails unless --keep is given. ACC_TESTS names the tests to run, in
# order (see its default at the end). ACC_SAVE names a directory to copy
# the logs and results to.
#
# Everything runs in network namespaces named arsacc-*, and nothing in the
# host's own: no interface, route, rule, nft rule or sysctl there changes.
#
#   arsacc-h1      the real host: uplink eth0 11.0.0.1/24, default via
#                  11.0.0.2; slot stand-in on arsonist0 172.30.0.1/30
#   arsacc-inet    the internet: 11.0.0.2/24 to the host, 12.0.2.1/24 to
#                  the client, forwarding between them
#   arsacc-client  an outside client, 12.0.2.2/24
#   arsacc-slot    a builder slot's stand-in, 172.30.0.2/30 on arsonist0
#
# systemd: the units `stack up` writes go to /run/systemd/system, never
# /etc: stack commands run in a mount namespace of their own with
# /run/systemd/system bound over /etc/systemd/system, and a systemctl that
# enables and disables with --runtime. Drop-ins in /run/systemd/system give
# arsonist-stack-network.service and arsonist-stack@.service
# NetworkNamespacePath=/run/netns/arsacc-h1, refusing to start anywhere
# else, and give arsonist-publish.service ARSONIST_HOST_NETNS, so that its
# ExecStartPost, run as shipped, joins the proxy to arsacc-h1 rather than
# to PID 1's network. The proxy itself runs in the network namespace
# systemd makes for it, as on a real host. Images are pulled from the host's namespace, then `stack up`
# in arsacc-h1 finds them converted.
#
# State, configuration, binaries, certificates and logs live under ACC_ROOT
# (/var/tmp/arsonist-acc-net). Setup takes a snapshot of the host
# (stack-acceptance-host.py snapshot); cleanup removes everything the run
# made and compares a second snapshot with it. SIGINT, SIGTERM or SIGHUP
# stop the test running and everything it started, then clean up.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/.." && pwd)
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

keep=0
arsonist_src=
upgrade_src=
init_src=
phases=()
while [ $# -gt 0 ]; do
    case "$1" in
    --keep) keep=1 ;;
    --arsonist) arsonist_src=$2; shift ;;
    --upgrade) upgrade_src=$2; shift ;;
    --init) init_src=$2; shift ;;
    setup | test | cleanup) phases+=("$1") ;;
    *) echo "usage: $0 [--keep] [--arsonist PATH] [--upgrade PATH] [--init PATH] [setup|test|cleanup]..." >&2; exit 2 ;;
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
config=$ACC_ROOT/config.toml
state=$ACC_ROOT/state
unitdir=/run/systemd/system
dropin=arsacc-netns.conf
namespaces=(h1 inet client slot)
tls_probe=$here/tls-publish-probe.py
probe=$here/netns-probe.py

# As stack-acceptance.sh pins them.
KERNEL=${ACC_KERNEL:-ghcr.io/necessary-nu/arsonist-kernel@sha256:32225371504046c4b38b0c36adfdc4e4ceb0d346f4c9386cb1f7747987cdac82}
PY=docker.io/library/python:3.13-alpine@sha256:758d04216452bb905dc25d2c34792b88c111eb4306b754a4cabb655293fca8a5

HOST=11.0.0.1
CLIENT=12.0.2.2
SLOT=172.30.0.2
UI_NAME=ci.arsacc.test
RELAY_NAME=relay.ci.arsacc.test
PUBLISH=arsonist-publish.service

ns() {
    local name=$1
    shift
    ip netns exec "arsacc-$name" "$@"
}
# h1 CMD...: CMD in arsacc-h1 with the host's own mounts, as systemd runs
# the stack's units there.
h1() { nsenter --net=/run/netns/arsacc-h1 -- "$@"; }
ars() { h1 "$bin" --config "$config" "$@"; }
# h1_stack ARG...: `arsonist stack ARG...` in arsacc-h1, whose unit files
# land in /run/systemd/system and whose enabling is for this boot only.
h1_stack() {
    h1 unshare --mount --propagation private -- sh -c \
        'mount --bind /run/systemd/system /etc/systemd/system && exec "$@"' sh \
        env PATH="$shim:$PATH" "$bin" --config "$config" stack "$@"
}
ars_pull() { "$bin" --config "$config" "$@"; }
host_py() { python3 -I "$here/stack-acceptance-host.py" "$@"; }
now() { date +%s.%N; }
log() { printf '\n== %s\n' "$*"; }
pass() { printf 'PASS  %s\n' "$1" | tee -a "$results"; }
fail() { printf 'FAIL  %s: %s\n' "$1" "$2" | tee -a "$results"; }
finding() { printf 'NOTE  %s\n' "$*" | tee -a "$results"; }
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
soon() {
    local what=$1 start=$SECONDS
    shift
    if wait_until "$@"; then pass "$what (after $((SECONDS - start)) s)"; else fail "$what" "not within $1 s"; fi
}
# tls FROM ARG...: tls-publish-probe.py connect ARG... in arsacc-FROM.
tls() {
    local from=$1
    shift
    ns "$from" python3 -I "$tls_probe" connect "$@" --timeout 5
}
inst() { echo "arsonist-stack@acc:$1.service"; }
jlog() { journalctl --no-pager -q -o cat -u "$(inst "$1")" --since "@$2"; }
proxy_pid() { systemctl show -P MainPID "$PUBLISH"; }
active() { [ "$(systemctl show -P ActiveState "$1")" = active ]; }
caps() { awk '/^Cap(Prm|Eff|Bnd|Amb):/ {printf "%s%s ", $1, $2}' "/proc/$1/status"; }
netns_of() { stat -L -c %i "/proc/$1/ns/net"; }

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
# find_upgrade PRIMARY: another build than PRIMARY, for the upgrade.
find_upgrade() {
    local p
    for p in "$upgrade_src" "$repo/target/debug/arsonist" "$repo/target/release/arsonist" \
        "$repo/target/x86_64-unknown-linux-gnu/debug/arsonist"; do
        [ -n "$p" ] && [ -x "$p" ] && ! cmp -s "$p" "$1" && { echo "$p"; return; }
    done
    echo "no second arsonist build to upgrade to; build one (see the header) or pass --upgrade" >&2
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
fetch() {
    if [ ! -f "$3" ] || ! echo "$2  $3" | sha256sum -c --quiet - 2>/dev/null; then
        curl -fsSL -o "$3" "$1"
    fi
    echo "$2  $3" | sha256sum -c --quiet -
}

install_binaries() {
    local src init version sha dir
    src=$(find_arsonist)
    init=$(find_init "$src")
    if file -L "$init" | grep -q interpreter; then
        echo "$init is dynamically linked; a guest's init must be static" >&2
        exit 1
    fi
    mkdir -p "$ACC_ROOT/bin" "$ACC_ROOT/download"
    install -m 0755 "$src" "$bin"
    install -m 0755 "$(find_upgrade "$src")" "$ACC_ROOT/bin/arsonist-upgrade"
    install -m 0755 "$init" "$ACC_ROOT/bin/arsonist-init"
    version=$(sed -n 's/^pub const VERSION: &str = "\(.*\)";/\1/p' "$repo/crates/arsonist-vm/src/firecracker.rs")
    sha=$(sed -n 's/^const SHA256: &str = "\(.*\)";/\1/p' "$repo/crates/arsonist-vm/src/firecracker.rs")
    fetch "https://github.com/firecracker-microvm/firecracker/releases/download/$version/firecracker-$version-x86_64.tgz" \
        "$sha" "$ACC_ROOT/download/firecracker.tgz"
    dir=release-$version-x86_64
    tar -xzf "$ACC_ROOT/download/firecracker.tgz" -C "$ACC_ROOT/download" "$dir/firecracker-$version-x86_64" "$dir/jailer-$version-x86_64"
    install -m 0755 "$ACC_ROOT/download/$dir/firecracker-$version-x86_64" "$ACC_ROOT/bin/firecracker"
    install -m 0755 "$ACC_ROOT/download/$dir/jailer-$version-x86_64" "$ACC_ROOT/bin/jailer"
}

mkns() {
    ip netns add "arsacc-$1"
    ns "$1" sh -c 'ip link set lo up; for c in all default; do echo 0 >/proc/sys/net/ipv4/conf/$c/rp_filter; done'
}
# veth A DEV_A ADDR_A B DEV_B ADDR_B: a pair made inside A, never in the
# host's namespace.
veth() {
    ip -n "arsacc-$1" link add "$2" type veth peer name "$5" netns "arsacc-$4"
    ip -n "arsacc-$1" addr add "$3" dev "$2"
    ip -n "arsacc-$4" addr add "$6" dev "$5"
    ip -n "arsacc-$1" link set "$2" up
    ip -n "arsacc-$4" link set "$5" up
}
setup_namespaces() {
    local n
    for n in "${namespaces[@]}"; do mkns "$n"; done
    veth inet eth1 11.0.0.2/24 h1 eth0 "$HOST/24"
    veth inet eth2 12.0.2.1/24 client eth0 "$CLIENT/24"
    veth h1 arsonist0 172.30.0.1/30 slot eth0 "$SLOT/30"
    ip -n arsacc-h1 route add default via 11.0.0.2
    ip -n arsacc-client route add default via 12.0.2.1
    ip -n arsacc-slot route add default via 172.30.0.1
    # So that the client's tries at the stacks subnet reach the host, to be
    # dropped there, rather than stop at the internet.
    ip -n arsacc-inet route add 172.31.0.0/24 via "$HOST"
    ns inet sh -c 'echo 1 >/proc/sys/net/ipv4/ip_forward'
}

# A CA, and a certificate from it for each of the ui and the relay.
setup_pki() {
    mkdir -p "$pki"
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 \
        -subj "/CN=arsacc tls publish CA" -keyout "$pki/ca.key" -out "$pki/ca.pem" 2>/dev/null
    local leaf
    for leaf in "ui $UI_NAME" "relay $RELAY_NAME"; do
        # shellcheck disable=SC2086
        set -- $leaf
        openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=$2" \
            -keyout "$pki/$1.key" -out "$pki/$1.csr" 2>/dev/null
        openssl x509 -req -in "$pki/$1.csr" -CA "$pki/ca.pem" -CAkey "$pki/ca.key" -CAcreateserial \
            -days 2 -out "$pki/$1.pem" -extfile <(echo "subjectAltName=DNS:$2") 2>/dev/null
    done
}

write_config() {
    mkdir -p "$state"
    cat >"$config" <<EOF
# Written by scripts/tls-publish-acceptance.sh.
state_dir = "$state"

[network]
subnet = "172.30.0.0/16"
dns = ["12.0.0.53"]
uplink = "eth0"

[firecracker]
firecracker = "$ACC_ROOT/bin/firecracker"
jailer = "$ACC_ROOT/bin/jailer"

[kernel]
image = "$KERNEL"

[stacks]
kernel = "$KERNEL"
subnet = "172.31.0.0/24"

[stacks.grants.acc]
paths = ["$stackdir"]
publish = ["80/tcp", "443/tls", "8443/tls", "7842/udp"]
server_names = { ui = ["$UI_NAME"], relay = ["$RELAY_NAME"] }
tls_default = { 443 = "ui" }
egress = true
vcpus = 4
memory = "1G"
EOF
}

# write_stack RELAY_TLS: the stack file, the relay publishing the tls
# entries RELAY_TLS beside 7842/udp.
write_stack() {
    mkdir -p "$stackdir/guest"
    install -m 0644 "$tls_probe" "$probe" "$stackdir/guest/"
    install -m 0644 "$pki/ca.pem" "$pki/ui.pem" "$pki/relay.pem" "$stackdir/guest/"
    install -m 0600 "$pki/ui.key" "$pki/relay.key" "$stackdir/guest/"
    cat >"$stackdir/acc.toml" <<EOF
name = "acc"

[services.server]
image = "$PY"
vcpus = 1
memory = "256M"
publish = ["80/tcp"]
command = ["python3", "/acc/netns-probe.py", "serve", "server", "tcp:80"]
files = [{ host = "guest", guest = "/acc" }]
ready = { tcp = 80 }

[services.ui]
image = "$PY"
vcpus = 1
memory = "256M"
publish = ["443/tls"]
command = ["python3", "/acc/tls-publish-probe.py", "serve", "ui", "443", "/acc/ui.pem", "/acc/ui.key"]
files = [{ host = "guest", guest = "/acc" }]
ready = { tcp = 443 }

[services.relay]
image = "$PY"
vcpus = 1
memory = "256M"
publish = [$1, "7842/udp"]
command = ["sh", "-c", "python3 /acc/netns-probe.py serve relay udp:7842 & exec python3 /acc/tls-publish-probe.py serve relay 3340 /acc/relay.pem /acc/relay.key"]
files = [{ host = "guest", guest = "/acc" }]
ready = { tcp = 3340 }

[jobs.egress]
image = "$PY"
vcpus = 1
memory = "256M"
network = "egress"
after = ["ui", "relay"]
command = ["sh", "-c", "echo ACC egress \$(python3 /acc/tls-publish-probe.py connect $HOST 443 --sni $RELAY_NAME --ca /acc/ca.pem --alpn acme-tls/1)"]
files = [{ host = "guest", guest = "/acc" }]
EOF
}

# The units, confined to arsacc-h1, and the systemctl stack commands use.
write_units() {
    mkdir -p "$shim"
    cat >"$shim/systemctl" <<EOF
#!/bin/sh
# Written by scripts/tls-publish-acceptance.sh: stack units are enabled for
# this boot only, in /run/systemd/system.
case "\$1" in
enable | disable) verb=\$1; shift; exec $(command -v systemctl) "\$verb" --runtime "\$@" ;;
esac
exec $(command -v systemctl) "\$@"
EOF
    chmod 0755 "$shim/systemctl"
    local u
    for u in arsonist-stack-network.service arsonist-stack@.service; do
        mkdir -p "$unitdir/$u.d"
        cat >"$unitdir/$u.d/$dropin" <<EOF
# Written by scripts/tls-publish-acceptance.sh, which removes it: the
# stack's units run in arsacc-h1's network namespace, and nowhere else.
[Service]
NetworkNamespacePath=/run/netns/arsacc-h1
ExecStartPre=/bin/sh -c 'test "\$\$(stat -L -c %%i /proc/self/ns/net)" = "\$\$(stat -L -c %%i /run/netns/arsacc-h1)"'
EOF
    done
    mkdir -p "$unitdir/$PUBLISH.d"
    cat >"$unitdir/$PUBLISH.d/$dropin" <<EOF
# Written by scripts/tls-publish-acceptance.sh, which removes it: the
# command that joins the proxy to the host joins it to arsacc-h1 rather
# than PID 1's network, and the proxy finds its binary under /var/tmp,
# which its PrivateTmp= would hide.
[Service]
Environment=ARSONIST_HOST_NETNS=/run/netns/arsacc-h1
BindReadOnlyPaths=$ACC_ROOT/bin
EOF
    systemctl daemon-reload
}

phase_setup() {
    [ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 1; }
    [ -c /dev/kvm ] || { echo "no /dev/kvm" >&2; exit 1; }
    local tool
    for tool in nft ip nsenter unshare python3 openssl mkfs.erofs mkfs.ext4 systemctl journalctl curl \
        sha256sum file tar systemd-analyze; do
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
    setup_namespaces
    setup_pki
    write_config
    write_stack '"443:3340/tls", "8443:3340/tls"'
    ars network up
    write_units
    log "pulling images from the host's namespace"
    ars_pull stack pull -f "$stackdir/acc.toml"
}

test_versions() {
    log "versions"
    {
        echo "arsonist: $("$bin" --version) ($(sha256sum "$bin" | cut -c1-16))"
        echo "upgrade: $("$ACC_ROOT/bin/arsonist-upgrade" --version) ($(sha256sum "$ACC_ROOT/bin/arsonist-upgrade" | cut -c1-16))"
        echo "arsonist-init: $("$ACC_ROOT/bin/arsonist-init" --version 2>&1 | head -1)"
        echo "firecracker: $("$ACC_ROOT/bin/firecracker" --version | head -1)"
        echo "kernel image: $KERNEL"
        echo "host kernel: $(uname -r)"
        echo "systemd: $(systemctl --version | head -1)"
        echo "nft: $(nft --version)"
        echo "openssl: $(openssl version)"
    } | tee "$work/versions.txt"
}

# [spec:ars:req:stack.network.tls/test]
# [spec:ars:req:stack.network.tls.names/test]
# [spec:ars:req:stack.network.publish+1/test]
test_up() {
    log "stack up: ui and relay on 443 by server name, server on 80/tcp, relay on 7842/udp"
    now >"$work/up.since"
    h1_stack up -f "$stackdir/acc.toml" --wait 2>&1 | tee "$work/up.log" || fail "stack up --wait" "failed; see $work/up.log"
    check "stack up wrote $PUBLISH to $unitdir alone" \
        sh -c "test -e '$unitdir/$PUBLISH' && ! test -e /etc/systemd/system/$PUBLISH"
    soon "$PUBLISH is active" 30 active "$PUBLISH"
    soon "the proxy listens on 443 and 8443" 30 sh -c \
        "journalctl --no-pager -q -o cat -u $PUBLISH --since @$(cat "$work/up.since") | grep -q 'listening on port 8443'"
    expect "the routes file lists both ports" '"443"' cat "$state/stacks/publish/routes.json"
    expect "the stack table translates 443 and 8443 to the proxy" 'tcp dport \{ 443, 8443 \} dnat to 172\.31\.0\.[0-9]+' \
        h1 nft list chain ip arsonist_stacks publish
    expect "arsacc-h1 routes the proxy's answers by mark" '^1443:.*fwmark 0x20000000/0x20000000 lookup 1443' \
        h1 ip rule show pref 1443
    expect "and has the reverse-path filter look past that rule" '^1442:.*fwmark 0x20000000/0x20000000 iif arsvc[0-9]+ lookup main' \
        h1 ip rule show pref 1442
    expect "to the proxy's veth" '^default via 172\.31\.0\.[0-9]+ dev arsvc[0-9]+' h1 ip route show table 1443
    h1_stack ps acc | tee "$work/ps.txt"
    expect "stack ps shows the tls publishes" '443:3340/tls,8443:3340/tls,7842/udp' cat "$work/ps.txt"
}

test_proxy_confined() {
    log "$PUBLISH, confined"
    local pid uid
    pid=$(proxy_pid)
    echo "$pid" >"$work/proxy.pid"
    uid=$(awk '/^Uid:/ {print $2}' "/proc/$pid/status")
    detail="uid $uid"
    check "the proxy runs as a dynamic user, not root" test "$uid" -ge 61184 -a "$uid" -le 65519
    expect "its capability sets hold CAP_NET_RAW and CAP_NET_BIND_SERVICE alone" \
        "^CapPrm:0000000000002400 CapEff:0000000000002400 CapBnd:0000000000002400 CapAmb:0000000000002400 $" caps "$pid"
    expect "no new privileges, and a seccomp filter" "^NoNewPrivs:1 Seccomp:2 " \
        sh -c "awk '/^(NoNewPrivs|Seccomp):/ {printf \"%s%s \", \$1, \$2}' /proc/$pid/status"
    detail="its netns $(netns_of "$pid"), arsacc-h1's $(stat -L -c %i /run/netns/arsacc-h1), the host's $(netns_of 1)"
    check "it runs in a network namespace of its own, neither arsacc-h1's nor the host's" sh -c \
        "[ $(netns_of "$pid") != $(stat -L -c %i /run/netns/arsacc-h1) ] && [ $(netns_of "$pid") != $(netns_of 1) ]"
    expect "where its veth is eth0 in the proxy's block" 'inet 172\.31\.0\.[0-9]+/30' \
        nsenter --net="/proc/$pid/ns/net" ip -4 -o addr show dev eth0
    expect "and every packet its veth brings is delivered to it" '^1443:.*iif eth0 lookup 1443' \
        nsenter --net="/proc/$pid/ns/net" ip rule show pref 1443
    expect "it cannot read the stacks' state directory" "Permission denied|No such file" \
        nsenter --target "$pid" --mount --setuid "$uid" --setgid "$uid" -- cat "$state/stacks/addresses.json"
    systemctl show -p CapabilityBoundingSet -p AmbientCapabilities -p DynamicUser -p PrivateNetwork \
        -p ProtectSystem -p RestrictAddressFamilies -p NoNewPrivileges "$PUBLISH" >"$work/publish-unit-properties.txt"
    sed "s/^/INFO  $PUBLISH| /" "$work/publish-unit-properties.txt" | tee -a "$results"
    finding "systemd-analyze security $PUBLISH: $(systemd-analyze security "$PUBLISH" 2>&1 | tail -1)"
}

# [spec:ars:req:stack.network.tls/test]
# [spec:ars:req:stack.network.tls.names/test]
test_routing() {
    log "routing by server name, with real TLS and each unit's own certificate"
    local ca=(--ca "$pki/ca.pem")
    expect "internet -> 443 $UI_NAME: ui, with its certificate, sees the client's address and port" \
        "^ui saw $CLIENT:40001 sni=$UI_NAME alpn=- cn=$UI_NAME\$" \
        tls client "$HOST" 443 --sni "$UI_NAME" "${ca[@]}" --sport 40001
    expect "internet -> 443 $RELAY_NAME with ALPN acme-tls/1: relay, with its own certificate" \
        "^relay saw $CLIENT:40002 sni=$RELAY_NAME alpn=acme-tls/1 cn=$RELAY_NAME\$" \
        tls client "$HOST" 443 --sni "$RELAY_NAME" "${ca[@]}" --alpn acme-tls/1 --sport 40002
    expect "the name in mixed case reaches the relay" "^relay saw $CLIENT:[0-9]+ sni=Relay\.CI\.arsacc\.test .*cn=$RELAY_NAME\$" \
        tls client "$HOST" 443 --sni Relay.CI.arsacc.test "${ca[@]}"
    expect "no server name on 443: ui, the default, which also has its name" "^ui saw $CLIENT:[0-9]+ sni=- " \
        tls client "$HOST" 443 --ca none
    expect "an unknown name on 443: ui, the default" "^ui saw $CLIENT:[0-9]+ sni=other\.arsacc\.test " \
        tls client "$HOST" 443 --sni other.arsacc.test --ca none
    expect "internet -> 8443 $RELAY_NAME: relay" "^relay saw $CLIENT:[0-9]+ sni=$RELAY_NAME .*cn=$RELAY_NAME\$" \
        tls client "$HOST" 8443 --sni "$RELAY_NAME" "${ca[@]}"
    expect "8443 has no default: $UI_NAME there is closed" "^CLOSED$" \
        tls client "$HOST" 8443 --sni "$UI_NAME" --ca none
    expect "8443 has no default: no server name is closed" "^CLOSED$" tls client "$HOST" 8443 --ca none
    expect "HTTP on 443 is closed" "^CLOSED$" \
        ns client python3 -I "$tls_probe" raw "$HOST" 443 474554202f20485454502f312e310d0a0d0a
    expect "plain 80/tcp beside it reaches the server" "^server saw $CLIENT$" \
        ns client python3 -I "$probe" connect tcp "$HOST" 80 --timeout 5
    expect "plain 7842/udp beside it reaches the relay" "^relay saw $CLIENT$" \
        ns client python3 -I "$probe" connect udp "$HOST" 7842 --timeout 5
    expect "a builder slot -> 443 $RELAY_NAME: relay sees the slot's address" "^relay saw $SLOT:[0-9]+ .*cn=$RELAY_NAME\$" \
        tls slot "$HOST" 443 --sni "$RELAY_NAME" "${ca[@]}"
    expect "the egress job -> 443 $RELAY_NAME: relay sees the job's address" \
        "^ACC egress relay saw 172\.31\.0\.[0-9]+:[0-9]+ sni=$RELAY_NAME alpn=acme-tls/1 cn=$RELAY_NAME\$" \
        jlog egress "$(cat "$work/up.since")"
    expect "the relay logged the client's own address" "^relay 3340 from $CLIENT:40002 sni=$RELAY_NAME\$" \
        jlog relay "$(cat "$work/up.since")"
    local proxy_addr
    proxy_addr=$(h1 ip -4 route show table 1443 | awk '{print $3; exit}')
    expect "the internet cannot reach the proxy's own address" "^TIMEOUT$" \
        ns client python3 -I "$tls_probe" connect "$proxy_addr" 443 --ca none --timeout 2
    expect "nor can a slot" "^TIMEOUT$" ns slot python3 -I "$tls_probe" connect "$proxy_addr" 443 --ca none --timeout 2
}

ui_saw_held() { jlog ui "$held_since" | grep -q "^ui 443 from $CLIENT:40003 "; }

# [spec:ars:req:stack.network.tls/test]
test_reload() {
    log "a stack change reloads the routes while a connection stays open"
    local since
    since=$(now)
    held_since=$since
    tls client "$HOST" 443 --sni "$UI_NAME" --ca "$pki/ca.pem" --sport 40003 --hold-until "$work/release" \
        >"$work/held.out" 2>&1 &
    echo $! >"$work/held.pid"
    soon "the held connection reached the ui" 20 ui_saw_held
    write_stack '"443:3340/tls"'
    grep -A6 'services.relay' "$stackdir/acc.toml" | grep '^publish' | sed 's/^/INFO  the relay now: /' | tee -a "$results"
    h1_stack up -f "$stackdir/acc.toml" --wait 2>&1 | tee "$work/up2.log" || fail "stack up with the relay off 8443" "failed"
    soon "the proxy stopped listening on 8443" 10 sh -c \
        "journalctl --no-pager -q -o cat -u $PUBLISH --since @$since | grep -q 'stopped listening on port 8443'"
    expect "8443 is no longer published" "^(REFUSED|CLOSED|TIMEOUT)$" tls client "$HOST" 8443 --sni "$RELAY_NAME" --ca none
    expect "443 still reaches the restarted relay" "^relay saw $CLIENT:" \
        tls client "$HOST" 443 --sni "$RELAY_NAME" --ca "$pki/ca.pem"
    detail="pid $(proxy_pid), was $(cat "$work/proxy.pid")"
    check "the proxy was not restarted" test "$(proxy_pid)" = "$(cat "$work/proxy.pid")"
    touch "$work/release"
    wait "$(cat "$work/held.pid")" || true
    expect "the connection held across the change still answers" "^ui saw $CLIENT:[0-9]+ .* / ui echo after the hold$" \
        cat "$work/held.out"
}

sandbox_of() {
    awk '/^(Uid|Gid|CapPrm|CapEff|CapBnd|CapAmb|NoNewPrivs|Seccomp):/ {printf "%s%s ", $1, $2}' "/proc/$1/status"
}
gone() { ! running "$1"; }
plog() { journalctl --no-pager -q -o cat -u "$PUBLISH" --since "@$1"; }
cgroup_procs() {
    sort -n "/sys/fs/cgroup$(systemctl show -P ControlGroup "$PUBLISH")/cgroup.procs" 2>/dev/null | paste -sd' ' -
}
# mid_handoff SINCE: the reload command has ended, systemd waits for the
# proxy to finish the reload, and the proxy has started its successor.
mid_handoff() {
    [ "$(state_of)" = reloading/reload-notify ] && [ "$(wc -w <<<"$(cgroup_procs)")" -ge 2 ] &&
        plog "$1" | grep -q 'reloading: starting'
}
procs_are() { [ "$(cgroup_procs)" = "$1" ]; }
state_of() { echo "$(systemctl show -P ActiveState "$PUBLISH")/$(systemctl show -P SubState "$PUBLISH")"; }
listening_since() { plog "$1" | grep -q 'listening on port 443$'; }

# with_traffic WHAT CMD...: CMD, which reloads the proxy one way or
# another, while a connection to the ui sits open and idle, one to the
# relay passes data, and clients connect to 443 over and over; then what
# became of them, and of the old and new processes.
with_traffic() {
    local what=$1 old new since held chat looping old_sandbox old_ns
    shift
    old=$(proxy_pid)
    old_sandbox=$(sandbox_of "$old")
    old_ns=$(netns_of "$old")
    since=$(now)
    rm -f "$work/release" "$work/loop-done"
    tls client "$HOST" 443 --sni "$UI_NAME" --ca "$pki/ca.pem" --hold-until "$work/release" \
        >"$work/$what-held.out" 2>&1 &
    held=$!
    tls client "$HOST" 443 --sni "$RELAY_NAME" --ca "$pki/ca.pem" --chat-until "$work/release" \
        >"$work/$what-chat.out" 2>&1 &
    chat=$!
    ns client python3 -I "$tls_probe" loop "$HOST" 443 --sni "$UI_NAME" --ca "$pki/ca.pem" \
        --until "$work/loop-done" >"$work/$what-loop.out" 2>&1 &
    looping=$!
    sleep 2
    "$@" 2>&1 | tee "$work/$what.log" || fail "$what: $*" "failed; see $work/$what.log"
    new=$(proxy_pid)
    detail="MainPID $old, then $new"
    check "$what: once it returns, MainPID has moved to the new process" test "$new" != "$old" -a "$new" != 0
    expect "$what: systemd has the unit active and running" '^active/running$' state_of
    detail="$(sandbox_of "$new"), where the old one had $old_sandbox"
    check "$what: the new process has the old one's user, capabilities, no_new_privs and seccomp" \
        test "$(sandbox_of "$new")" = "$old_sandbox"
    detail="its netns $(netns_of "$new"), the old one's $old_ns"
    check "$what: it runs in the old one's network namespace" test "$(netns_of "$new")" = "$old_ns"
    expect "$what: its parent is systemd" '^PPid:[[:space:]]+1$' grep '^PPid:' "/proc/$new/status"
    check "$what: the old process still runs, carrying the open connections" running "$old"
    sleep 2
    touch "$work/loop-done"
    wait "$looping" || true
    expect "$what: clients connecting across it saw no failure" '^ok=[1-9][0-9]* failed=0$' \
        cat "$work/$what-loop.out"
    touch "$work/release"
    wait "$held" "$chat" || true
    expect "$what: an idle connection open across it still answers" \
        "^ui saw $CLIENT:[0-9]+ .* / ui echo after the hold\$" cat "$work/$what-held.out"
    expect "$what: a connection passing data across it never broke" '/ chatted [1-9][0-9]* lines$' \
        cat "$work/$what-chat.out"
    soon "$what: the old process exited once its connections had closed" 15 gone "$old"
    expect "$what: and said why" 'its last connection has closed; exiting' plog "$since"
    detail=$(plog "$since" | grep -E 'Got notification message|reception only permitted|not our child' || true)
    check "$what: systemd refused no notification and supervised no stranger" test -z "$detail"
    plog "$since" >"$work/$what.journal"
}

# [spec:ars:req:stack.network.tls.reload/test]
test_publish_reload() {
    log "systemctl reload $PUBLISH, with connections open, passing data and arriving"
    with_traffic reload systemctl reload "$PUBLISH"
    expect "the new process runs $bin" "^$bin\$" readlink "/proc/$(proxy_pid)/exe"
}

# [spec:ars:req:stack.network.tls.reload/test]
test_publish_upgrade() {
    log "an upgrade to another build: stack up reloads the proxy into it"
    install -m 0755 "$ACC_ROOT/bin/arsonist-upgrade" "$bin"
    expect "once replaced, the running proxy's binary is a deleted file" ' \(deleted\)$' \
        readlink "/proc/$(proxy_pid)/exe"
    with_traffic upgrade h1_stack up -f "$stackdir/acc.toml" --wait
    expect "stack up reloaded the proxy" "reloading $PUBLISH into $bin" cat "$work/upgrade.log"
    detail=$(sha256sum "/proc/$(proxy_pid)/exe" "$ACC_ROOT/bin/arsonist-upgrade" | cut -c1-16 | paste -sd' ' -)
    check "the new process runs the new build" cmp -s "/proc/$(proxy_pid)/exe" "$ACC_ROOT/bin/arsonist-upgrade"
}

# [spec:ars:req:stack.network.tls.reload/test]
test_handoff_failures() {
    log "a new process that never listens; a restart and a stop during a handoff"
    local routes=$state/stacks/publish/routes.json mode old since t0 during
    mode=$(stat -c %a "$routes")
    # The proxy reads its routes as its dynamic user. Unreadable, they keep
    # a new process from listening; the running proxy has them already.
    trap "chmod $mode '$routes'" EXIT
    chmod 000 "$routes"
    old=$(proxy_pid)
    since=$(now)
    t0=$SECONDS
    systemctl reload "$PUBLISH" || fail "systemctl reload, the new process never listening" "it failed"
    finding "with the new process never listening, systemctl reload returned after $((SECONDS - t0)) s"
    detail="MainPID $(proxy_pid), was $old"
    check "the old process is still the main one" test "$(proxy_pid)" = "$old"
    expect "it killed the new process after 30 s" 'did not listen within 30s, and was killed' plog "$since"
    expect "and went on serving" 'the reload failed: .*; going on as before' plog "$since"
    soon "only the old process is left" 10 procs_are "$old"
    expect "it still passes connections" "^ui saw $CLIENT:" tls client "$HOST" 443 --sni "$UI_NAME" --ca "$pki/ca.pem"

    log "a restart during a handoff"
    since=$(now)
    systemctl reload --no-block "$PUBLISH"
    soon "the proxy has started a new process, and systemd waits for it" 10 mid_handoff "$since"
    during=$(cgroup_procs)
    t0=$SECONDS
    systemctl restart "$PUBLISH" || fail "systemctl restart during a handoff" "it failed"
    finding "systemctl restart during a handoff ($during) took $((SECONDS - t0)) s"
    chmod "$mode" "$routes"
    expect "the unit is active and running" '^active/running$' state_of
    detail="$(cgroup_procs), during the handoff $during"
    check "one new process is left, none of the handoff's" sh -c \
        "[ \$(echo '$(cgroup_procs)' | wc -w) = 1 ] && ! echo ' $during ' | grep -q ' $(proxy_pid) '"
    soon "it listens again once it can read its routes" 20 listening_since "$since"
    expect "and passes connections" "^ui saw $CLIENT:" tls client "$HOST" 443 --sni "$UI_NAME" --ca "$pki/ca.pem"

    log "a stop during a handoff"
    chmod 000 "$routes"
    since=$(now)
    systemctl reload --no-block "$PUBLISH"
    soon "the proxy has started a new process, and systemd waits for it" 10 mid_handoff "$since"
    during=$(cgroup_procs)
    t0=$SECONDS
    systemctl stop "$PUBLISH" || fail "systemctl stop during a handoff" "it failed"
    finding "systemctl stop during a handoff ($during) took $((SECONDS - t0)) s"
    expect "the unit is inactive" '^inactive/dead$' state_of
    for p in $during; do check "process $p of the handoff is gone" gone "$p"; done
    chmod "$mode" "$routes"
    since=$(now)
    systemctl start "$PUBLISH"
    soon "started again, it listens" 30 listening_since "$since"

    log "a stop right behind a reload"
    since=$(now)
    systemctl reload --no-block "$PUBLISH"
    systemctl stop "$PUBLISH"
    # The reload command exits 0 at SIGTERM, but a SIGTERM that comes while
    # systemd still sets the command up, before its handler, kills it and
    # leaves the unit failed: a gap the design accepts, recorded here.
    finding "a stop right behind a reload left the unit $(state_of). A stop that arrives before the reload command's handler is installed leaves the unit failed, which the design accepts; systemctl reset-failed or the next start clears it. systemd said: $(plog "$since" |
        grep -E 'Control process|reloading: starting|Failed' | tr '\n' ';')"
    systemctl reset-failed "$PUBLISH" 2>/dev/null || true
    since=$(now)
    systemctl start "$PUBLISH"
    soon "started again, it listens" 30 listening_since "$since"
}

# [spec:ars:req:stack.network.tls.reload/test]
test_stop_during_drain() {
    log "a stop while the old process finishes its connections"
    local old new since held t0
    rm -f "$work/release"
    tls client "$HOST" 443 --sni "$UI_NAME" --ca "$pki/ca.pem" --hold-until "$work/release" \
        >"$work/drain-held.out" 2>&1 &
    held=$!
    sleep 2
    old=$(proxy_pid)
    since=$(now)
    systemctl reload "$PUBLISH"
    new=$(proxy_pid)
    detail="MainPID $old, then $new"
    check "the reload moved MainPID" test "$new" != "$old"
    check "the old process carries the open connection" running "$old"
    t0=$(now)
    systemctl stop "$PUBLISH"
    finding "systemctl stop during the drain took $(python3 -c "print(round($(now) - $t0, 2))") s"
    check "the stop ended the old process" gone "$old"
    check "and the new one" gone "$new"
    expect "the unit is inactive" '^inactive/dead$' state_of
    expect "the old process stopped with the connection open" 'stopping, with 1 connection\(s\) open' plog "$since"
    touch "$work/release"
    wait "$held" || true
    detail=$(cat "$work/drain-held.out")
    check "the connection it carried was closed" sh -c "! grep -q 'echo after the hold' '$work/drain-held.out'"
    since=$(now)
    systemctl start "$PUBLISH"
    soon "started again, it listens" 30 listening_since "$since"
}

set_rp() { h1 sh -c "echo $2 >/proc/sys/net/ipv4/conf/$1/rp_filter"; }
restart_proxy() {
    local since
    since=$(now)
    systemctl restart "$PUBLISH"
    wait_until 30 listening_since "$since"
}

# [spec:ars:req:stack.network.tls.reverse-path/test]
test_reverse_path() {
    log "a strict reverse-path filter in arsacc-h1"
    local tap since
    trap 'set_rp all 0; set_rp default 0' EXIT
    set_rp default 1
    restart_proxy
    tap=$(h1 ip -4 route show table 1443 | awk '{print $5; exit}')
    expect "the proxy's veth, $tap, made strict by default, has rp_filter 0" '^0$' \
        h1 cat "/proc/sys/net/ipv4/conf/$tap/rp_filter"
    expect "and tls publishes reach their units" "^ui saw $CLIENT:" \
        tls client "$HOST" 443 --sni "$UI_NAME" --ca "$pki/ca.pem"
    set_rp all 1
    since=$(now)
    restart_proxy
    expect "stack publish wire warns while all's rp_filter is 1" 'net.ipv4.conf.all.rp_filter is 1, strict,' \
        plog "$since"
    expect "and stack up does" 'net.ipv4.conf.all.rp_filter is 1, strict,' h1_stack up -f "$stackdir/acc.toml"
    expect "with all strict, tls publishes do not reach their units, as warned" '^TIMEOUT$' \
        tls client "$HOST" 443 --sni "$UI_NAME" --ca none
    set_rp all 0
    set_rp default 0
    restart_proxy
    expect "with all 0 again, tls publishes reach their units" "^ui saw $CLIENT:" \
        tls client "$HOST" 443 --sni "$UI_NAME" --ca "$pki/ca.pem"
}

test_down() {
    log "stack down"
    h1_stack down acc --volumes 2>&1 | tee "$work/down.log" || fail "stack down acc" "failed"
    soon "$PUBLISH stopped" 30 sh -c "! systemctl is-active -q $PUBLISH"
    check "and its unit file is gone" sh -c "! test -e '$unitdir/$PUBLISH'"
    soon "the proxy's veth went with its namespace: no arsvc device is left in arsacc-h1" 20 \
        sh -c "! nsenter --net=/run/netns/arsacc-h1 ip -o link show | grep -q ' arsvc'"
    expect "the routes file routes nothing" '"ports": \{\}' cat "$state/stacks/publish/routes.json"
    systemctl stop arsonist-stack-network.service
    check "stopping arsonist-stack-network.service unloads the stack firewall" \
        sh -c "! nsenter --net=/run/netns/arsacc-h1 nft list table ip arsonist_stacks >/dev/null 2>&1"
    detail=$(h1 ip rule show pref 1442; h1 ip rule show pref 1443)
    check "and removes the rules for the proxy's answers" test -z "$detail"
}

test_leftovers() {
    log "what is left in arsacc-h1"
    detail=$(ip netns pids arsacc-h1 | xargs -r ps -o pid=,args= -p)
    check "nothing runs in arsacc-h1 once the stack is down" test -z "$detail"
    detail=$(systemctl list-units --all --plain --no-legend 'arsonist*' | grep -v ' inactive ' || true)
    check "no arsonist unit is active" test -z "$detail"
}

ACC_TESTS=${ACC_TESTS:-test_versions test_up test_proxy_confined test_routing test_reload test_publish_reload test_publish_upgrade test_handoff_failures test_stop_during_drain test_reverse_path test_down test_leftovers}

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

harness_processes() {
    host_py processes "$ACC_ROOT" "$tls_probe" "${netns_inodes:-}"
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
    if [ -x "$bin" ] && [ -f "$config" ] && [ -e /run/netns/arsacc-h1 ]; then
        h1_stack down acc --volumes 2>/dev/null || true
    fi
    local u pid
    pid=$(systemctl show -P MainPID "$PUBLISH" 2>/dev/null || echo 0)
    [ "$pid" = 0 ] || netns_inodes="$netns_inodes,$(netns_of "$pid" 2>/dev/null || true)"
    systemctl stop "$PUBLISH" 2>/dev/null || true
    systemctl stop arsonist-stack-network.service 2>/dev/null || true
    for u in $(systemctl list-units --all --no-legend --plain 'arsonist-stack*' 'arsonist-publish*' | awk '{print $1}'); do
        systemctl stop "$u" 2>/dev/null || true
    done
    rm -f "$unitdir/arsonist-stack-network.service" "$unitdir/arsonist-stack@.service" "$unitdir/$PUBLISH"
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
        local after diff docker ours
        after=$(host_py snapshot)
        diff=$(diff <(echo "$before") <(echo "$after") | grep '^[<>]' || true)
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
