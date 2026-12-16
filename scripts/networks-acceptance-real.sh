# shellcheck shell=bash
# Sourced by networks-acceptance.sh, whose harness it shares: the tests of
# what runs for real on arson-1 and arson-8. `arsonist install` under the
# host's systemd; a unit booted with an older arsonist-init; members of a
# host with a 9000-byte uplink, at the network's MTU; throughput from a
# VM, in WireGuard and on the carriage; and real VMs at both ends of a
# WireGuard pair, arson-1's and arson-8's, while the pair leaves
# WireGuard and comes back.

enabled() { systemctl is-enabled "$1" 2>&1; }
# rp_filter_after_udev: arsmesh0's and arswg0's rp_filter in arsacc-h1,
# each set to 2 and then given to systemd-sysctl as udev's 99-systemd.rules
# gives a new device, with /etc/sysctl.d the directory install wrote to.
rp_filter_after_udev() {
    h1 unshare --mount --propagation private -- sh -c 'mount --bind "$0" /etc/sysctl.d &&
        for d in arsmesh0 arswg0; do
            echo 2 >"/proc/sys/net/ipv4/conf/$d/rp_filter" &&
                /usr/lib/systemd/systemd-sysctl --prefix="/net/ipv4/conf/$d" &&
                cat "/proc/sys/net/ipv4/conf/$d/rp_filter"
        done | tr "\n" " "' "$sysctl_dir"
}

# What `arsonist install` wrote and started on arson-1, under the host's
# systemd: setup ran it.
# [spec:ars:req:host.operations.reconcile/test]
# [spec:ars:req:network.wireguard/test]
test_install() {
    log "arsonist install on arson-1, a host with [mesh]"
    sed 's/^/INFO  install| /' "$work/install.log" | tee -a "$results"
    local u missing=
    for u in "${installed_units[@]}"; do [ -f "$unitdir/$u" ] || missing="$missing $u"; done
    detail="missing:$missing"
    check "install wrote its units, arsonist-mesh.service and arsonist-stack-network.service among them" test -z "$missing"
    helper units "$work/units" "${installed_units[@]}" <"$work/units/install-print.txt"
    detail=$(for u in "${installed_units[@]}"; do cmp -s "$work/units/$u" "$unitdir/$u" || echo "$u differs"; done)
    check "as install --print prints them" test -z "$detail"
    detail=$(find /etc/systemd/system /etc/sysctl.d -name 'arsonist*' -o -name '90-arsonist-mesh.conf')
    check "and nothing in /etc" test -z "$detail"
    expect "the mesh's unit runs the mesh with arson-1's configuration" \
        "^ExecStart=$bin --config $(conf 1) mesh run$" grep '^ExecStart=' "$unitdir/arsonist-mesh.service"
    expect "and requires the stack firewall's" "^Requires=arsonist-stack-network.service$" \
        grep '^Requires=' "$unitdir/arsonist-mesh.service"
    for u in arsonist-network.service arsonist-images.timer arsonist-stack-network.service arsonist-mesh.service; do
        expect "install enabled $u, for this boot only through the shim" "^enabled-runtime$" enabled "$u"
    done
    check "and started host networking" active arsonist-network.service
    expect "and the image timer" "^active$" systemctl show -P ActiveState arsonist-images.timer
    soon "and the stack firewall" 30 active arsonist-stack-network.service
    soon "and the mesh" 30 active arsonist-mesh.service
    detail="net ns $(readlink "/proc/$(mesh_pid)/ns/net" 2>&1 || true)"
    check "in arsacc-h1" same_netns "$(mesh_pid)"
    soon "the mesh came up from them: arsmesh0 and arswg0 in arsacc-h1" 30 \
        sh -c "ip netns exec arsacc-h1 ip link show arsmesh0 && ip netns exec arsacc-h1 ip link show arswg0"
    soon "and a connection to arson-2" 30 path_is 1 arson-2 direct
    expect "install wrote the mesh's sysctl.d file, which names both devices" \
        "^net.ipv4.conf.arsmesh0.rp_filter = 0;net.ipv4.conf.arswg0.rp_filter = 0;$" \
        sh -c "grep -v '^#' '$sysctl_dir/90-arsonist-mesh.conf' | tr '\n' ';'"
    expect "with it, udev's systemd-sysctl run writes 0 on them, not the vendor's 2" "^0 0 $" rp_filter_after_udev
}

# ucat STACK UNIT SINCE: the stack unit's journal since SINCE; ulog, each
# line stamped with when the host had it.
ucat() { journalctl --no-pager -q -o cat -u "arsonist-stack@$1:$2.service" --since "@$3"; }
ulog() { journalctl --no-pager -q -o short-unix -u "arsonist-stack@$1:$2.service" --since "@$3"; }
# member_of N NETWORK UNIT: the address host N gave UNIT on NETWORK.
member_of() {
    python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["members"][sys.argv[2]][sys.argv[3]]["address"])' \
        "$(state "$1")/stacks/addresses.json" "$2" "$3"
}
# tap_of N STACK UNIT: the tap host N gave UNIT of STACK.
tap_of() {
    python3 -I -c 'import json,sys; print("arsvc%d" % json.load(open(sys.argv[1]))["stacks"][sys.argv[2]][sys.argv[3]])' \
        "$(state "$1")/stacks/addresses.json" "$2" "$3"
}

# An arsonist-init built before the newest change to network.guest speaks
# an earlier boot protocol than this arsonist. The host must refuse to
# boot it (runtime.boot.static-init), and does so before the unit has a
# tap; with this arsonist's init the same unit boots and joins fdb.
# [spec:ars:req:network.guest+1/test]
# [spec:ars:req:runtime.boot.static-init+1/test]
test_old_init() {
    log "a unit on fdb with an arsonist-init from before the newest change to network.guest"
    local old=$ACC_ROOT/bin/arsonist-init-old since out rc address
    if [ ! -x "$old" ]; then
        finding "test_old_init skipped: no --old-init was given"
        return 0
    fi
    sed "/^jailer = /a init = \"$old\"" "$(conf 1)" >"$work/old-init.toml"
    expect "arsonist status says what boot protocol the older init speaks, and that the host would refuse it" \
        "^init +$old, unusable: it speaks boot protocol [0-9]+ and this arsonist [0-9]+; use the arsonist-init built with this arsonist$" \
        "$bin" --config "$work/old-init.toml" status
    mkdir -p "$stackdir/guest"
    cat >"$stackdir/old.toml" <<EOF
name = "old"

[services.aged]
image = "$PY"
memory = "256M"
command = ["python3", "/acc/unit.py", "run", "aged", "/acc/plan.aged"]
files = [{ host = "guest", guest = "/acc" }]
networks.fdb = { links = { "u2.arson-2" = ["4500/tcp"] } }
EOF
    printf '%s\n' identity addresses "path u2.arson-2" \
        "probe aged-to-u2.arson-2:4500/tcp-linked-served u2@src saw tcp u2.arson-2 4500" "say done" wait \
        >"$stackdir/guest/plan.aged"
    ars_pull stack pull -f "$stackdir/old.toml"
    cp "$(conf 1)" "$work/config.toml.current"
    cp "$work/old-init.toml" "$(conf 1)"
    since=$(now)
    rc=0
    out=$(h1_stack up --wait -f "$stackdir/old.toml" 2>&1) || rc=$?
    # This arsonist's init back, and the unit stopped so that no restart
    # boots with it, before anything can end the test.
    h1_stack stop old aged >/dev/null 2>&1 || true
    cp "$work/config.toml.current" "$(conf 1)"
    echo "$out" >"$work/up-old.log"
    expect "stack up --wait fails: the unit did not start" "^exit [1-9][0-9]*: .*old:aged (failed|exited)" \
        echo "exit $rc: $(tr '\n' ' ' <<<"$out")"
    expect "its supervisor refused the init, naming both boot protocols" \
        "guest init $old: it speaks boot protocol [0-9]+ and this arsonist [0-9]+" ucat old aged "$since"
    detail=$(ucat old aged "$since" | g 'old:aged: booting')
    check "it booted nothing" test -z "$detail"
    detail=$(ns h1 ip -o link show "$(tap_of 1 old aged)" 2>/dev/null || true)
    check "and made no tap" test -z "$detail"
    since=$(now)
    h1_stack restart old aged >/dev/null
    if wait_log_unit old aged "$since" 'ACC aged done' 300; then
        out=$(ucat old aged "$since")
        echo "$out" >"$work/aged.log"
        address=$(member_of 1 fdb aged)
        expect "with this arsonist's init back, the same unit boots and carries its fdb address on eth0" \
            "ADDR [0-9]+: eth0 +inet $address/32 " echo "$out"
        expect "a route for fdb from that address" "ROUTE 10\.77\.0\.0/24 via [0-9.]+ dev eth0 .*src $address" echo "$out"
        expect "at the network's MTU, which the guest's busybox ip leaves out of the route" \
            "PATH u2\.arson-2 src=$address mtu=$((LAN_MTU - 86))$" echo "$out"
        expect "and /etc/hosts entries for its link's target" "HOSTS 10\.77\.0\.18 u2\.arson-2$" echo "$out"
        probe_results "$out" "old:aged"
    else
        fail "old:aged with this arsonist's init" "no done; $(ucat old aged "$since" | tail -3 | tr '\n' ';')"
    fi
    h1_stack down old --volumes >/dev/null 2>&1 || fail "stack down old" "failed"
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

PAIR_RATE=500
PAIR_SECONDS=150
# Stacks near on arson-1 and far on arson-8, one unit each on duo. Each
# boots once the other's member name resolves, sends the other an
# 8000-byte TCP message and datagram, and then streams numbered datagrams
# to it for PAIR_SECONDS while counting those that come back.
write_pair_stacks() {
    local side peer
    mkdir -p "$stackdir/guest"
    install -m 0644 "$here/stack-acceptance-unit.py" "$stackdir/guest/unit.py"
    install -m 0644 "$here/netns-probe.py" "$stackdir/guest/netns-probe.py"
    install -m 0644 "$probe" "$stackdir/guest/mesh-netns-probe.py"
    printf 'python3 /acc/mesh-netns-probe.py serve "$@" >/dev/null 2>&1 &\n' >"$stackdir/guest/serve.sh"
    for side in near far; do
        if [ "$side" = near ]; then peer=far.arson-8; else peer=near.arson-1; fi
        cat >"$stackdir/$side.toml" <<EOF
name = "$side"

[services.$side]
image = "$PY"
memory = "512M"
vcpus = 2
command = ["python3", "/acc/unit.py", "run", "$side", "/acc/plan.$side"]
files = [{ host = "guest", guest = "/acc" }]
networks.duo = { serve = ["4500/tcp", "4500/udp", "5300/udp"], links = { "$peer" = ["4500/tcp", "4500/udp", "5300/udp"] } }
EOF
        printf '%s\n' "run sh /acc/serve.sh $side tcp:4500 udp:4500" identity addresses "path $peer" \
            "await $peer 4500 300" "$(run_send tcp "$peer" 4500 8000 big)" "$(run_send udp "$peer" 4500 8000 big-udp --df)" \
            "say ready" \
            "background python3 /acc/mesh-netns-probe.py stream $peer 5300 --rate $PAIR_RATE --seconds $PAIR_SECONDS --size 1200 --label $side" \
            wait >"$stackdir/guest/plan.$side"
    done
}
both_links() { link_is 1 arson-8 "$1" && link_is 8 arson-1 "$1"; }
# devs N: host N's arswg0 and arsmesh0 counters, "WG_TX WG_RX MESH_TX
# MESH_RX" in bytes.
devs() {
    local d k out=()
    for d in arswg0 arsmesh0; do
        for k in tx rx; do out+=("$(ns "h$1" cat "/sys/class/net/$d/statistics/${k}_bytes" 2>/dev/null || echo 0)"); done
    done
    echo "${out[*]}"
}
# carried WHEN DEVICE BEFORE AFTER: from two snapshots of `devs 1` and
# `devs 8`, DEVICE carried the stream both ways at both arson-1 and
# arson-8, at least 1 MB each way, and the other mesh device a tenth of
# that at most.
carried() {
    local when=$1 dev=$2 host i on_tx on_rx off_tx off_rx
    local -a a b
    read -ra a <<<"$3"
    read -ra b <<<"$4"
    for host in 1 8; do
        i=$([ "$host" = 1 ] && echo 0 || echo 4)
        local wt=$((b[i] - a[i])) wr=$((b[i + 1] - a[i + 1])) mt=$((b[i + 2] - a[i + 2])) mr=$((b[i + 3] - a[i + 3]))
        if [ "$dev" = arswg0 ]; then on_tx=$wt on_rx=$wr off_tx=$mt off_rx=$mr; else on_tx=$mt on_rx=$mr off_tx=$wt off_rx=$wr; fi
        detail="arswg0 sent $wt and received $wr bytes, arsmesh0 sent $mt and received $mr"
        check "$when, arson-$host sent and received the stream through $dev alone ($detail)" \
            test "$on_tx" -ge 1000000 -a "$on_rx" -ge 1000000 -a "$((off_tx * 10))" -le "$on_tx" -a "$((off_rx * 10))" -le "$on_rx"
    done
}
unit_netns_is() {
    local pid
    pid=$(systemctl show -P MainPID "$1")
    [ "$pid" != 0 ] && [ "$(stat -L -c %i "/proc/$pid/ns/net")" = "$(stat -L -c %i "/run/netns/$2")" ]
}
# pair_side SIDE PEER SINCE SELF PEER_ADDRESS: what SIDE's VM said of PEER
# as it booted.
pair_side() {
    local side=$1 peer=$2 since=$3 self=$4 there=$5 out
    out=$(ucat "$side" "$side" "$since")
    echo "$out" >"$work/$side.log"
    expect "$side's /etc/hosts names $peer" "HOSTS ${there//./\\.} ${peer//./\\.}$" echo "$out"
    expect "$side sends to $peer from its duo address, at duo's MTU on a 9000-byte uplink" \
        "PATH ${peer//./\\.} src=${self//./\\.} mtu=$((LAN_MTU - 86))$" echo "$out"
    expect "an 8000-byte TCP message from $side to $peer" "^0 ${peer%%.*} saw $self$" sent big <<<"$out"
    expect "and an 8000-byte datagram with DF" "^0 ${peer%%.*} saw $self$" sent big-udp <<<"$out"
}

# Real Firecracker VMs at both ends of a pair that kernel WireGuard
# carries, each streaming datagrams to the other while the pair leaves
# WireGuard, its port blocked, and comes back, its routes moved over
# routing netlink. Loss around the moves is a finding, with the load.
# [spec:ars:req:network.wireguard/test]
# [spec:ars:req:network.carriage+1/test]
# [spec:ars:req:network.guest+1/test]
test_vm_pair() {
    log "real VMs at both ends of a WireGuard pair: near on arson-1, far on arson-8"
    write_pair_stacks
    ars_pull stack pull -f "$stackdir/near.toml"
    "$bin" --config "$(conf 8)" stack pull -f "$stackdir/far.toml"
    soon "arson-1's pair with arson-8, on the 9000-byte LAN, is in WireGuard at both ends" 90 both_links wireguard
    expect "over arson-8's address on the direct path, port 7844" "WireGuard carries arson-8's blocks over 11\.1\.0\.8:7844" \
        mesh_log 1
    local since near far t0 t_block t_out t_unblock t_in t_end side peer report n
    local s0 s1 s2 s3 s4 s5 l1 l3 l5 pids=()
    since=$(now)
    h1_stack up -f "$stackdir/near.toml" 2>&1 | tee "$work/up-near.log" || fail "stack up near" "failed"
    h8_units far far
    h8_stack up -f "$stackdir/far.toml" 2>&1 | tee "$work/up-far.log" || fail "stack up far on arson-8" "failed"
    h8_units far far
    detail=$(find /etc/systemd/system "$unitdir" -maxdepth 1 -name 'arsonist-stack@far*.service')
    check "arson-8's stack up wrote no unit file systemd reads" test -z "$detail"
    soon "far's supervisor runs under systemd in arsacc-h8" 60 unit_netns_is "arsonist-stack@far:far.service" arsacc-h8
    check "near's in arsacc-h1" unit_netns_is "arsonist-stack@near:near.service" arsacc-h1
    if ! wait_log_unit near near "$since" 'ACC near ready' 300 || ! wait_log_unit far far "$since" 'ACC far ready' 300; then
        fail "near and far booted" "near: $(ucat near near "$since" | tail -3 | tr '\n' ';') far: $(ucat far far "$since" | tail -3 | tr '\n' ';')"
        return 0
    fi
    pass "near and far booted, each once the other's member name resolved"
    near=$(member_of 1 duo near)
    far=$(member_of 8 duo far)
    pair_side near far.arson-8 "$since" "$near" "$far"
    pair_side far near.arson-1 "$since" "$far" "$near"
    expect "far's tap on arson-8 carries duo's MTU" " mtu $((LAN_MTU - 86)) " ns h8 ip link show "$(tap_of 8 far far)"

    log "near and far stream to each other while the pair leaves WireGuard and comes back"
    for side in near far; do
        wait_log_unit "$side" "$side" "$since" "ACC $side streaming" 60 || fail "$side's stream" "it did not start"
    done
    # Beside each gap: how late the host's own sleeps wake, and each host
    # namespace's drop counters, each second.
    ip netns exec arsacc-h1 python3 -I "$here/networks-acceptance.py" wakes "$work/wakes.txt" &
    pids+=($!)
    for n in 1 8; do
        ip netns exec "arsacc-h$n" python3 -I "$here/networks-acceptance.py" counters "$work/counters-h$n.jsonl" &
        pids+=($!)
    done
    t0=$(now)
    s0="$(devs 1) $(devs 8)"
    sleep 10
    t_block=$(now)
    s1="$(devs 1) $(devs 8)"
    l1=$(load)
    expect "in WireGuard, arson-8's block routes to arswg0 at metric 10" "arswg0/10 " routes_to 1 10.85.0.128/28
    lan_cut 1 8 "udp dport 7844"
    soon "with WireGuard's port blocked, the pair returns to the carriage at both ends" 30 both_links carriage
    t_out=$(now)
    s2="$(devs 1) $(devs 8)"
    expect "arson-8's block routes to arsmesh0 alone" "^arsmesh0/20 $" routes_to 1 10.85.0.128/28
    sleep 10
    t_unblock=$(now)
    s3="$(devs 1) $(devs 8)"
    l3=$(load)
    lan_mend
    soon "unblocked, the pair is in WireGuard again at both ends" 120 both_links wireguard
    t_in=$(now)
    s4="$(devs 1) $(devs 8)"
    sleep 10
    t_end=$(now)
    s5="$(devs 1) $(devs 8)"
    l5=$(load)
    finding "the pair was on the carriage at both ends $(python3 -c "print(f'{$t_out - $t_block:.1f}')") s after the block, and in WireGuard again $(python3 -c "print(f'{$t_in - $t_unblock:.1f}')") s after the unblock; $(load)"
    carried "in WireGuard" arswg0 "$s0" "$s1"
    carried "on the carriage" arsmesh0 "$s2" "$s3"
    carried "in WireGuard again" arswg0 "$s4" "$s5"
    for side in near far; do
        wait_log_unit "$side" "$side" "$since" "ACC $side sent " "$((PAIR_SECONDS + 60))" ||
            fail "$side's stream" "it did not finish"
    done
    kill "${pids[@]}" 2>/dev/null || true
    wait "${pids[@]}" 2>/dev/null || true
    journalctl --no-pager -q -o short-unix -u arsonist-mesh.service --since "@$(cat "$work/unit.since")" \
        >"$work/h1.mesh.journal" 2>&1 || true
    local line
    while read -r line; do
        finding "arson-1's mesh at $(python3 -c "import sys; t, b, u = map(float, sys.argv[1:]); print(f'block{t - b:+.1f} s, unblock{t - u:+.1f} s')" \
            "${line%% *}" "$t_block" "$t_unblock"): ${line#*: }"
    done < <(awk -v from="$t_block" '$1 >= from && /arson-8/ && /WireGuard|carriage/' "$work/h1.mesh.journal")
    for side in near far; do ulog "$side" "$side" "$since" >"$work/$side.stream.log" || true; done
    for side in near far; do
        if [ "$side" = near ]; then peer=far; else peer=near; fi
        report=$(helper stream "$side" "$PAIR_RATE" "wireguard=start-block carriage=out-unblock back=in-end" \
            start="$t0" block="$t_block" out="$t_out" unblock="$t_unblock" in="$t_in" end="$t_end" \
            wakes="$work/wakes.txt" counters="h1:$work/counters-h1.jsonl,h8:$work/counters-h8.jsonl" \
            sender="$work/$peer.stream.log" <"$work/$side.stream.log" 2>&1 || true)
        echo "$report" >"$work/$side.report.txt"
        sed "s/^/INFO  $peer to $side| /" <<<"$report" | tee -a "$results"
        expect "$side got $peer's datagrams in every second WireGuard carried the pair" \
            "^phase wireguard: .*every second got some: yes$" echo "$report"
        expect "and in every second on the carriage" "^phase carriage: .*every second got some: yes$" echo "$report"
        expect "and in every second in WireGuard again" "^phase back: .*every second got some: yes$" echo "$report"
        local phase at
        for phase in wireguard carriage back; do
            case $phase in wireguard) at=$l1 ;; carriage) at=$l3 ;; back) at=$l5 ;; esac
            finding "$peer to $side, $phase: $(g "^phase $phase: " <<<"$report" | sed 's/^phase [a-z]*: //; s/; every second.*//'); drops: $(g "^phase $phase drops: " <<<"$report" | sed 's/^phase [a-z]* drops: //'); $at"
        done
        finding "$peer to $side in all, $PAIR_RATE datagrams a second: $(g '^sent ' <<<"$report")"
    done
}
