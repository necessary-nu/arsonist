#!/usr/bin/env bash
# Measures the prototype iroh carriage against plain routing and kernel
# WireGuard between two hosts, each a network namespace with a unit behind
# it, in an unprivileged user, network and PID namespace. No root: the
# WireGuard baseline needs only the wireguard module to be loaded already
# (it is skipped, and reported pending, when it is not).
#
# It runs as init of a PID namespace of its own, so that however it ends,
# even killed outright, the kernel kills every process it started, and with
# them the network namespaces they hold.
#
#   bench/mesh-carriage/run.sh [options]
#     --reps N          repetitions of every measurement (default 5)
#     --duration S      seconds measured per test (default 10), after
#     --omit S          seconds of warm-up left out (default 2)
#     --scenarios LIST  default "lan lan9000 wan"
#     --configs LIST    default "plain wg iroh-permissive iroh-default"
#     --profile         also take CPU profiles of the carriage (LAN, 1 stream)
#     --out DIR         default bench/mesh-carriage/results/<timestamp>
#     --cpu-weight N    run in a systemd user scope with this CPUWeight
#                       beside the user's other scopes (default 0: none).
#                       It favours the carriage over kernel WireGuard, whose
#                       kworkers stay in the root cgroup, so it is off.
#
# Topology (addresses made up):
#
#   unit-a 10.77.1.2 -veth- host-a 10.77.1.1 | 192.168.50.1 =link= 192.168.50.2 | host-b 10.77.2.1 -veth- unit-b 10.77.2.2
#
# The link is a veth pair (lan, lan9000) or, for wan, two TAP devices joined
# by `mesh-carriage wire`, which delays each frame 25 ms each way and drops
# 0.5% in each direction; sch_netem is not loaded on the benchmark host and
# loading it needs root. Between the hosts each configuration carries
# 10.77.0.0/16 its own way: routed as is (plain), in kernel WireGuard (wg),
# or in the prototype (iroh-*: arsmesh0, a TUN device, over one iroh
# connection, with the permissive controller, iroh's default CUBIC or BBRv3).
# Variants of iroh-*: a -4conn suffix carries flows over four connections
# (hashed per flow) with four runtime workers, -w4 one connection with four
# workers; a -patched suffix uses noq with larger GSO sends and jumbo
# datagrams allowed (see patched/Cargo.toml).
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
bin="$here/target/release/mesh-carriage"
bin_patched="$here/patched/target/release/mesh-carriage-patched"
export PATH="/usr/sbin:/sbin:$PATH"

reps=5 duration=10 omit=2 profile=0 weight=0
scenarios="lan lan9000 wan"
configs="plain wg iroh-permissive iroh-default"
out=""
while [ $# -gt 0 ]; do
    case "$1" in
    --reps) reps=$2; shift ;;
    --duration) duration=$2; shift ;;
    --omit) omit=$2; shift ;;
    --scenarios) scenarios=$2; shift ;;
    --configs) configs=$2; shift ;;
    --profile) profile=1 ;;
    --out) out=$2; shift ;;
    --cpu-weight) weight=$2; shift ;;
    *) echo "unknown option $1" >&2; exit 2 ;;
    esac
    shift
done

if [ "${MESH_BENCH_INNER:-}" != 1 ]; then
    (cd "$here" && cargo build --release --locked)
    case "$configs" in
    *patched*) "$here/prepare-patched.sh" && cargo build --release --locked --manifest-path "$here/patched/Cargo.toml" ;;
    esac
    out=${out:-$here/results/$(date -u +%Y%m%dT%H%M%SZ)}
    mkdir -p "$out/logs"
    {
        echo "date: $(date -u +%FT%TZ)"
        echo "kernel: $(uname -r)"
        echo "cpu: $(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2- | sed 's/^ //'), $(nproc) online"
        echo "rustc: $(rustc --version)"
        for c in iroh noq noq-proto noq-udp aws-lc-rs; do
            echo "$c: $(awk -v n="$c" '$0=="name = \""n"\""{getline; gsub(/version = |"/,""); print}' "$here/Cargo.lock")"
        done
        echo "wireguard module: $([ -d /sys/module/wireguard ] && echo loaded || echo 'not loaded')"
        echo "sch_netem module: $([ -d /sys/module/sch_netem ] && echo loaded || echo 'not loaded')"
        echo "loadavg at start: $(cat /proc/loadavg)"
        echo "command: $0 --reps $reps --duration $duration --omit $omit --scenarios '$scenarios' --configs '$configs' $([ $profile = 1 ] && echo --profile)"
    } >"$out/env.txt"
    # The host's /proc, for kernel threads' CPU time: inside, /proc is the
    # new PID namespace's.
    exec 9</proc
    scope=()
    if [ "$weight" != 0 ] && command -v systemd-run >/dev/null; then
        scope=(systemd-run --user --scope --quiet --slice=-.slice -p "CPUWeight=$weight" --)
    fi
    echo "cpu weight: ${scope[*]:-none}" >>"$out/env.txt"
    MESH_BENCH_INNER=1 "${scope[@]}" unshare --user --map-root-user --net --pid --mount-proc --kill-child=TERM -- \
        "$0" --reps "$reps" --duration "$duration" --omit "$omit" --scenarios "$scenarios" \
        --configs "$configs" --out "$out" $([ $profile = 1 ] && echo --profile)
    echo "loadavg at end: $(cat /proc/loadavg)" >>"$out/env.txt"
    "$bin" report "$out/results.jsonl" >"$out/summary.md"
    echo "results in $out"
    exit 0
fi

# As init, the shell would ignore any signal it does not trap.
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

log() { echo "[$(date +%T)] $*" >&2; }
results="$out/results.jsonl"
logs="$out/logs"
hostproc=/proc/self/fd/9

ip link set lo up
for c in all default; do echo 0 >"/proc/sys/net/ipv4/conf/$c/rp_filter"; done

newns() {
    unshare --net sleep 1000000 </dev/null >/dev/null 2>&1 &
    local pid=$!
    while [ "$(readlink "/proc/$pid/ns/net")" = "$(readlink /proc/self/ns/net)" ]; do
        sleep 0.01
    done
    nsenter --target "$pid" --net sh -c '
        ip link set lo up
        for c in all default; do echo 0 >/proc/sys/net/ipv4/conf/$c/rp_filter; done'
    eval "$1=$pid"
}
in_ns() {
    local pid=$1
    shift
    nsenter --target "$pid" --net -- "$@"
}
wait_file() {
    for _ in $(seq 300); do
        [ -s "$1" ] && return 0
        sleep 0.1
    done
    log "timed out waiting for $1"
    return 1
}
stop() {
    for p in "$@"; do kill "$p" 2>/dev/null || true; done
    for p in "$@"; do wait "$p" 2>/dev/null || true; done
}

# scenario_up NAME: fresh namespaces and the link between the hosts.
scenario_up() {
    newns hosta
    newns hostb
    newns unita
    newns unitb
    scen_pids="$hosta $hostb $unita $unitb"
    wire_pid=""
    case "$1" in
    lan) link_mtu=1500 ;;
    lan9000) link_mtu=9000 ;;
    wan) link_mtu=1500 ;;
    esac
    if [ "$1" = wan ]; then
        rm -f "$logs/wire.ready"
        "$bin" wire --netns-a "/proc/$hosta/ns/net" --netns-b "/proc/$hostb/ns/net" --name up0 \
            --delay-ms 25 --loss 0.005 --ready-file "$logs/wire.ready" 2>>"$logs/wire.log" &
        wire_pid=$!
        scen_pids="$wire_pid $scen_pids"
        wait_file "$logs/wire.ready"
    else
        ip link add up0 netns "$hosta" type veth peer name up0 netns "$hostb"
    fi
    local i=1
    for h in $hosta $hostb; do
        in_ns "$h" ip link set up0 mtu "$link_mtu" up
        in_ns "$h" ip addr add "192.168.50.$i/24" dev up0
        in_ns "$h" sh -c 'echo 1 >/proc/sys/net/ipv4/ip_forward'
        i=$((i + 1))
    done
    in_ns "$hosta" ip link add tap0 type veth peer name eth0 netns "$unita"
    in_ns "$hostb" ip link add tap0 type veth peer name eth0 netns "$unitb"
    for side in a b; do
        local h u n
        if [ $side = a ]; then h=$hosta u=$unita n=1; else h=$hostb u=$unitb n=2; fi
        in_ns "$h" ip addr add "10.77.$n.1/24" dev tap0
        in_ns "$h" ip link set tap0 up
        in_ns "$u" ip addr add "10.77.$n.2/24" dev eth0
        in_ns "$u" ip link set eth0 up
        in_ns "$u" ip route add default via "10.77.$n.1"
    done
    # Started with nsenter itself (it execs, it does not fork), so that $!
    # is the program and not a subshell.
    nsenter --target "$unitb" --net -- "$bin" server --bind 10.77.2.2:5201 2>>"$logs/server.log" &
    server_pid=$!
    scen_pids="$server_pid $scen_pids"
    sleep 0.3
}

scenario_down() {
    stop $scen_pids
}

unit_mtu() {
    in_ns "$hosta" ip link set tap0 mtu "$1"
    in_ns "$unita" ip link set eth0 mtu "$1"
    in_ns "$hostb" ip link set tap0 mtu "$1"
    in_ns "$unitb" ip link set eth0 mtu "$1"
}

# config_up NAME: carry 10.77.0.0/16 between the hosts NAME's way. Sets
# cfg_pids (processes to stop) and cfg_cpu (client --cpu/--stats options).
config_up() {
    cfg_pids="" cfg_cpu=""
    case "$1" in
    plain)
        in_ns "$hosta" ip route replace 10.77.2.0/24 via 192.168.50.2 dev up0
        in_ns "$hostb" ip route replace 10.77.1.0/24 via 192.168.50.1 dev up0
        unit_mtu "$link_mtu"
        ;;
    wg)
        local wg_mtu=$((link_mtu - 60)) n=1
        for h in $hosta $hostb; do
            local peer=$((3 - n))
            in_ns "$h" ip link add wg0 type wireguard
            in_ns "$h" "$bin" wg-setup --ifname wg0 --seed "$n" --listen-port 51820 --peer-seed "$peer" \
                --endpoint "192.168.50.$peer:51820" --allowed "10.77.$peer.0/24"
            in_ns "$h" ip link set wg0 mtu "$wg_mtu" up
            in_ns "$h" ip route replace "10.77.$peer.0/24" dev wg0
            n=$((n + 1))
        done
        unit_mtu "$wg_mtu"
        ;;
    iroh-*)
        local spec=${1#iroh-} n=1 extra="" exe=$bin
        local cc=${spec%%-*}
        case "$spec" in *-4conn*) extra="--conns 4 --workers 4" ;; *-w4*) extra="--workers 4" ;; esac
        case "$spec" in *-patched*) exe=$bin_patched ;; esac
        [ "${2:-}" = profile ] && extra="$extra --profile $out/profile"
        for h in $hosta $hostb; do
            local peer=$((3 - n)) side
            side=$([ $n = 1 ] && echo a || echo b)
            rm -f "$logs/ready-$side" "$logs/stats-$side.json"
            # shellcheck disable=SC2086
            nsenter --target "$h" --net -- "$exe" carriage --listen "192.168.50.$n:7000" --peer "192.168.50.$peer:7000" \
                --seed "$n" --peer-seed "$peer" $([ $n = 1 ] && echo --connect) --cc "$cc" \
                --max-udp-payload $((link_mtu - 28)) --own-block "10.77.$n.0/24" \
                --peer-block "10.77.$peer.0/24" --icmp-src "10.77.$n.1" \
                --ready-file "$logs/ready-$side" --stats-file "$logs/stats-$side.json" \
                $extra$([ "${2:-}" = profile ] && echo "-$side.svg") 2>>"$logs/carriage-$side.log" &
            cfg_pids="$cfg_pids $!"
            cfg_cpu="$cfg_cpu --cpu carriage-$side=$! --stats carriage-$side=$logs/stats-$side.json"
            n=$((n + 1))
        done
        wait_file "$logs/ready-a"
        wait_file "$logs/ready-b"
        local mds
        mds=$(sed -n 's/.*"max_datagram_size":\([0-9]*\).*/\1/p' "$logs/ready-a")
        log "carriage up: $(cat "$logs/ready-a")"
        in_ns "$hosta" ip link set arsmesh0 mtu "$mds" up
        in_ns "$hostb" ip link set arsmesh0 mtu "$mds" up
        in_ns "$hosta" ip route replace 10.77.2.0/24 dev arsmesh0
        in_ns "$hostb" ip route replace 10.77.1.0/24 dev arsmesh0
        unit_mtu "$mds"
        ;;
    esac
    # Wait until the path carries packets: on wan, WireGuard's first
    # handshake can be lost, and it retries only after 5 s.
    local tries=0
    until in_ns "$unita" ping -c 1 -W 1 10.77.2.2 >/dev/null 2>&1; do
        tries=$((tries + 1))
        if [ $tries -ge 30 ]; then
            log "warning: $1: unit-b unreachable"
            break
        fi
    done
}

config_down() {
    case "$1" in
    wg) for h in $hosta $hostb; do in_ns "$h" ip link del wg0; done ;;
    iroh-*) stop $cfg_pids ;;
    esac
    in_ns "$hosta" ip route del 10.77.2.0/24 2>/dev/null || true
    in_ns "$hostb" ip route del 10.77.1.0/24 2>/dev/null || true
}

# measure SCENARIO CONFIG REP TEST CC ARGS...
measure() {
    local scen=$1 cfg=$2 rep=$3 test=$4 cc=$5
    shift 5
    local line
    # shellcheck disable=SC2086
    if line=$(in_ns "$unita" "$bin" client --to 10.77.2.2:5201 --duration "$duration" --omit "$omit" \
        --cc "$cc" --cpu "server=$server_pid" ${wire_pid:+--cpu wire=$wire_pid} $cfg_cpu \
        --netns "host-a=$hosta" --netns "host-b=$hostb" --netns "unit-b=$unitb" \
        --host-proc "$hostproc" --label "scenario=$scen" --label "config=$cfg" --label "rep=$rep" \
        --label "test=$test" "$@" 2>>"$logs/client.log"); then
        echo "$line" >>"$results"
        log "$scen $cfg rep $rep $test: $(echo "$line" | sed -n 's/.*"goodput_bps":\([0-9.e+]*\).*/\1/p' | awk '{printf "%.0f Mbit\/s", $1/1e6}')"
    else
        log "$scen $cfg rep $rep $test: failed (see $logs/client.log)"
    fi
}

udp_rate() {
    case "$1" in
    wan) echo 500000000 ;;
    *) echo 2000000000 ;;
    esac
}

for scen in $scenarios; do
    log "== $scen"
    scenario_up "$scen"
    ccs=cubic
    [ "$scen" = wan ] && ccs="cubic bbr"
    for rep in $(seq "$reps"); do
        for cfg in $configs; do
            if [ "$cfg" = wg ] && [ ! -d /sys/module/wireguard ]; then
                log "$scen wg: pending, the wireguard module is not loaded"
                continue
            fi
            config_up "$cfg"
            for cc in $ccs; do
                suffix=$([ "$cc" = cubic ] || echo "-$cc")
                measure "$scen" "$cfg" "$rep" "tcp1$suffix" "$cc" --mode tcp --streams 1
                measure "$scen" "$cfg" "$rep" "tcp4$suffix" "$cc" --mode tcp --streams 4
            done
            # Datagrams of 1372 bytes fit every configuration's MTU.
            measure "$scen" "$cfg" "$rep" udp cubic --mode udp --rate "$(udp_rate "$scen")" --size 1372
            config_down "$cfg"
        done
    done
    if [ "$profile" = 1 ] && [ "$scen" = lan ]; then
        config_up iroh-permissive profile
        pa=${cfg_pids# }
        pa=${pa%% *}
        pb=${cfg_pids##* }
        (sleep "$omit"; kill -USR1 "$pa" "$pb"; sleep "$duration"; kill -USR2 "$pa" "$pb") &
        measure "$scen" iroh-permissive profile tcp1-profiled cubic --mode tcp --streams 1
        sleep 1
        config_down iroh-permissive
    fi
    scenario_down
done
log "done"
