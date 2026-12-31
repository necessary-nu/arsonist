#!/usr/bin/env bash
# End-to-end Firecracker acceptance of opt-in `deploy = "overlap"` in confined
# network namespaces (zero changes to the host's own network).
#
# Usage:
#   sudo scripts/overlap-acceptance.sh --arsonist PATH --init PATH
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/.." && pwd)
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

arsonist_src=
init_src=
keep=0
while [ $# -gt 0 ]; do
    case "$1" in
    --arsonist) arsonist_src=$2; shift ;;
    --init) init_src=$2; shift ;;
    --keep) keep=1 ;;
    *) echo "usage: $0 --arsonist PATH --init PATH [--keep]" >&2; exit 2 ;;
    esac
    shift
done

[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 1; }
[ -c /dev/kvm ] || { echo "no /dev/kvm" >&2; exit 1; }
[ -x "$arsonist_src" ] || { echo "missing --arsonist binary" >&2; exit 1; }
[ -x "$init_src" ] || { echo "missing --init binary" >&2; exit 1; }
if file -L "$init_src" | grep -q 'interpreter'; then
    echo "$init_src must be statically linked" >&2
    exit 1
fi

OV_ROOT=/var/tmp/arsonist-ov-acc
NS=arsonist-ov
CLIENT_NS=arsonist-ov-client
bin=$OV_ROOT/bin/arsonist
init_bin=$OV_ROOT/bin/arsonist-init
config=$OV_ROOT/config.toml
state=$OV_ROOT/state
stackdir=$OV_ROOT/stack
work=$OV_ROOT/work
unitdir=/etc/systemd/system
dropins=(
    "$unitdir/arsonist-stack@.service.d/ov-netns.conf"
    "$unitdir/arsonist-stack-network.service.d/ov-netns.conf"
)

KERNEL=${ACC_KERNEL:-ghcr.io/necessary-nu/arsonist-kernel@sha256:32225371504046c4b38b0c36adfdc4e4ceb0d346f4c9386cb1f7747987cdac82}
PY=docker.io/library/python:3.13-alpine@sha256:758d04216452bb905dc25d2c34792b88c111eb4306b754a4cabb655293fca8a5

in_host() { nsenter --net="/run/netns/$NS" -- "$@"; }
in_client() { nsenter --net="/run/netns/$CLIENT_NS" -- "$@"; }
ars() { in_host "$bin" --config "$config" "$@"; }
log() { printf '\n== %s\n' "$*"; }

passed=0
failed=0
check() {
    local desc=$1; shift
    if "$@"; then
        printf 'PASS  %s\n' "$desc"
        passed=$((passed + 1))
    else
        printf 'FAIL  %s\n' "$desc"
        failed=$((failed + 1))
    fi
}

cleanup() {
    set +e
    [ "$keep" = 0 ] || return 0
    log "cleaning up confined overlap acceptance"
    if [ -x "$bin" ] && [ -f "$config" ] && ip netns list | grep -q "^$NS\b"; then
        ars stack down ov >/dev/null 2>&1 || true
        ars stack network down >/dev/null 2>&1 || true
    fi
    for u in arsonist-stack@ov:web:a.service arsonist-stack@ov:web:b.service arsonist-stack@ov:caller.service arsonist-stack-network.service; do
        systemctl stop "$u" >/dev/null 2>&1 || true
        systemctl disable "$u" >/dev/null 2>&1 || true
        systemctl reset-failed "$u" >/dev/null 2>&1 || true
        rm -rf "$unitdir/$u.d"
    done
    for f in "${dropins[@]}"; do
        rm -f "$f"
        rmdir "$(dirname "$f")" 2>/dev/null || true
    done
    rm -f "$unitdir/arsonist-stack@.service" "$unitdir/arsonist-stack-network.service"
    systemctl daemon-reload >/dev/null 2>&1 || true
    ip netns del "$CLIENT_NS" >/dev/null 2>&1 || true
    ip netns del "$NS" >/dev/null 2>&1 || true
    rm -rf "$OV_ROOT/state" "$OV_ROOT/stack" "$OV_ROOT/work" "$OV_ROOT/bin" "$OV_ROOT/run" "$OV_ROOT/config.toml"
}
trap cleanup EXIT

log "setting up binaries, Firecracker, and confined namespaces"
mkdir -p "$OV_ROOT/bin" "$OV_ROOT/download" "$state" "$stackdir/guest" "$work" "$OV_ROOT/run"
chmod 0755 "$OV_ROOT"
install -m 0755 "$arsonist_src" "$bin"
install -m 0755 "$init_src" "$init_bin"

version=$(sed -n 's/^pub const VERSION: &str = "\(.*\)";/\1/p' "$repo/crates/arsonist-vm/src/firecracker.rs")
sha=$(sed -n 's/^const SHA256: &str = "\(.*\)";/\1/p' "$repo/crates/arsonist-vm/src/firecracker.rs")
tgz=$OV_ROOT/download/firecracker-$version-x86_64.tgz
if [ ! -f "$tgz" ] || ! echo "$sha  $tgz" | sha256sum -c --quiet - 2>/dev/null; then
    curl -fsSL -o "$tgz" \
        "https://github.com/firecracker-microvm/firecracker/releases/download/$version/firecracker-$version-x86_64.tgz"
fi
echo "$sha  $tgz" | sha256sum -c --quiet -
dir=release-$version-x86_64
tar -xzf "$tgz" -C "$OV_ROOT/download" "$dir/firecracker-$version-x86_64" "$dir/jailer-$version-x86_64"
install -m 0755 "$OV_ROOT/download/$dir/firecracker-$version-x86_64" "$OV_ROOT/bin/firecracker"
install -m 0755 "$OV_ROOT/download/$dir/jailer-$version-x86_64" "$OV_ROOT/bin/jailer"

cat >"$config" <<EOF
state_dir = "$state"

[firecracker]
firecracker = "$OV_ROOT/bin/firecracker"
jailer = "$OV_ROOT/bin/jailer"

[network]
subnet = "172.30.0.0/16"
uplink = "vmbr0"

[kernel]
image = "$KERNEL"

[images]
auth_file = "$OV_ROOT/auth.json"

[stacks]
kernel = "$KERNEL"
subnet = "172.31.0.0/24"

[stacks.grants.ov]
publish = ["8080/tcp", "9090/tcp"]
paths = ["$stackdir"]
vcpus = 4
memory = "1G"
EOF

cat >"$stackdir/guest/web.py" <<'PYEOF'
import http.server, os, signal, socket, socketserver, sys, threading, time

VER = os.environ.get("APP_VERSION", "unknown")
MY_IP = socket.gethostbyname(socket.gethostname())
print(f"OV-WEB starting version={VER} ip={MY_IP}", flush=True)

class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass
    def do_GET(self):
        if self.path == "/slow":
            time.sleep(3.0)
            body = f"{VER}-drained@{MY_IP}\n".encode()
        else:
            body = f"{VER}@{MY_IP}\n".encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = False
    allow_reuse_address = True

srv = Server(("0.0.0.0", 8080), Handler)
def stop(signum, frame):
    print(f"OV-WEB sigterm version={VER} draining", flush=True)
    threading.Thread(target=srv.shutdown, daemon=True).start()
signal.signal(signal.SIGTERM, stop)
srv.serve_forever()
srv.server_close()
print(f"OV-WEB exited cleanly version={VER}", flush=True)
PYEOF

cat >"$stackdir/guest/caller.py" <<'PYEOF'
import http.server, socketserver, urllib.request, uuid

BOOT_ID = uuid.uuid4().hex[:8]
print(f"OV-CALLER starting boot={BOOT_ID}", flush=True)

class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass
    def do_GET(self):
        path = "/slow" if self.path == "/slow" else "/"
        with urllib.request.urlopen(f"http://web:8080{path}", timeout=10) as r:
            body = r.read().decode().strip()
        out = f"caller={BOOT_ID} {body}\n".encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True

Server(("0.0.0.0", 9090), Handler).serve_forever()
PYEOF

write_stack() {
    local ver=$1
    local cmd=$2
    cat >"$stackdir/ov.toml" <<EOF
name = "ov"

[services.web]
image = "$PY"
deploy = "overlap"
vcpus = 2
memory = "512M"
publish = ["8080:8080/tcp"]
env = { APP_VERSION = "$ver" }
files = [{ host = "guest", guest = "/ov" }]
command = $cmd
ready = { tcp = 8080, interval_secs = 1, timeout_secs = 15 }
stop_timeout_secs = 15

[services.caller]
image = "$PY"
vcpus = 2
memory = "512M"
publish = ["9090:9090/tcp"]
links = { web = ["8080/tcp"] }
after = ["web"]
files = [{ host = "guest", guest = "/ov" }]
command = ["python3", "-u", "/ov/caller.py"]
ready = { tcp = 9090, interval_secs = 1, timeout_secs = 30 }
stop_timeout_secs = 10
EOF
}

write_stack "v1" '["python3", "-u", "/ov/web.py"]'

log "pulling stack images from host namespace"
"$bin" --config "$config" stack pull -f "$stackdir/ov.toml"

ip netns del "$CLIENT_NS" >/dev/null 2>&1 || true
ip netns del "$NS" >/dev/null 2>&1 || true
ip netns add "$NS"
ip netns add "$CLIENT_NS"
ip netns exec "$NS" ip link set lo up
ip netns exec "$CLIENT_NS" ip link set lo up
ip netns exec "$NS" ip link add vmbr0 type veth peer name eth0 netns "$CLIENT_NS"
ip netns exec "$NS" ip addr add 11.0.0.1/24 dev vmbr0
ip netns exec "$NS" ip link set vmbr0 up
ip netns exec "$CLIENT_NS" ip addr add 11.0.0.2/24 dev eth0
ip netns exec "$CLIENT_NS" ip link set eth0 up
ip netns exec "$CLIENT_NS" ip route add default via 11.0.0.1

for f in "${dropins[@]}"; do
    mkdir -p "$(dirname "$f")"
    cat >"$f" <<EOF
[Service]
NetworkNamespacePath=/run/netns/$NS
ExecStartPre=/bin/sh -c 'test "\$\$(stat -L -c %%i /proc/self/ns/net)" = "\$\$(stat -L -c %%i /run/netns/$NS)"'
EOF
done
systemctl daemon-reload

log "1. initial deploy (v1 on slot a)"
ars stack up -f "$stackdir/ov.toml" --wait

ps1=$(ars stack ps ov)
echo "$ps1"
check "initial ps shows slot a ready" bash -c 'grep -q "slot a" <<<"$1" && grep -q "ready" <<<"$1"' _ "$ps1"

direct_v1=$(in_client curl -fsS http://11.0.0.1:8080/)
linked_v1=$(in_client curl -fsS http://11.0.0.1:9090/get)
echo "direct_v1=$direct_v1  linked_v1=$linked_v1"
caller_boot_1=$(awk '{print $1}' <<<"$linked_v1")
ip_a=$(cut -d@ -f2 <<<"$direct_v1")
check "direct publish returns v1" grep -q '^v1@' <<<"$direct_v1"
check "same-stack link returns v1" grep -q 'v1@' <<<"$linked_v1"

log "2. zero-downtime cutover (v1 slot a -> v2 slot b) with live probe + in-flight drain"
write_stack "v2" '["python3", "-u", "/ov/web.py"]'

# Launch continuous probe hitting both direct publish and same-stack link every 50ms.
cat >"$work/probe.py" <<'PYEOF'
import sys, time, urllib.request
stop_file, out_file = sys.argv[1], sys.argv[2]
errors = []
direct_vers = []
linked_vers = []
while not os.path.exists(stop_file):
    for label, url, acc in [
        ("direct", "http://11.0.0.1:8080/", direct_vers),
        ("linked", "http://11.0.0.1:9090/get", linked_vers),
    ]:
        try:
            with urllib.request.urlopen(url, timeout=3) as r:
                acc.append(r.read().decode().strip())
        except Exception as e:
            errors.append(f"{label}: {e}")
    time.sleep(0.05)
with open(out_file, "w") as f:
    f.write(f"errors={len(errors)}\n")
    f.write(f"direct_count={len(direct_vers)}\n")
    f.write(f"linked_count={len(linked_vers)}\n")
    f.write(f"direct_last={direct_vers[-1] if direct_vers else ''}\n")
    f.write(f"linked_last={linked_vers[-1] if linked_vers else ''}\n")
    for e in errors[:10]:
        f.write(f"ERR {e}\n")
PYEOF
sed -i '1s/^/import os\n/' "$work/probe.py"

rm -f "$work/stop_probe" "$work/probe.out" "$work/slow.out"
in_client python3 "$work/probe.py" "$work/stop_probe" "$work/probe.out" &
probe_pid=$!

# Start an in-flight 3-second request on Slot A right as cutover begins.
in_client curl -fsS http://11.0.0.1:8080/slow >"$work/slow.out" 2>&1 &
slow_pid=$!
sleep 0.3

ars stack up -f "$stackdir/ov.toml" --wait
touch "$work/stop_probe"
wait "$probe_pid"
wait "$slow_pid" || true

cat "$work/probe.out"
echo "slow_out=$(cat "$work/slow.out")"
check "zero errors on direct + linked probes across A->B cutover" grep -q '^errors=0$' "$work/probe.out"
check "in-flight /slow request drained cleanly on v1" grep -q '^v1-drained@' "$work/slow.out"

ps2=$(ars stack ps ov)
echo "$ps2"
direct_v2=$(in_client curl -fsS http://11.0.0.1:8080/)
linked_v2=$(in_client curl -fsS http://11.0.0.1:9090/get)
echo "direct_v2=$direct_v2  linked_v2=$linked_v2"
caller_boot_2=$(awk '{print $1}' <<<"$linked_v2")
ip_b=$(cut -d@ -f2 <<<"$direct_v2")

check "ps shows slot b active after cutover" grep -q "slot b" <<<"$ps2"
check "slot b uses distinct guest IP" test "$ip_a" != "$ip_b"
check "direct publish returns v2 from slot b" grep -q "^v2@$ip_b$" <<<"$direct_v2"
check "same-stack link returns v2 from slot b via DNAT" grep -q "v2@$ip_b$" <<<"$linked_v2"
check "caller VM never restarted during web cutover" test "$caller_boot_1" = "$caller_boot_2"
check "old slot a is inactive after drain" bash -c 'test "$(systemctl is-active arsonist-stack@ov:web:a.service || true)" = inactive'

logs_out=$(ars stack logs ov web)
check "stack logs reads both slot a and slot b journals" bash -c 'grep -q "version=v1" <<<"$1" && grep -q "version=v2" <<<"$1"' _ "$logs_out"

log "3. failed staging rollback (v3-broken fails ready; slot b v2 stays live)"
write_stack "v3-broken" '["sh", "-c", "echo OV-WEB broken; exit 1"]'
if ars stack up -f "$stackdir/ov.toml" --wait; then
    check "broken overlap deploy fails" false
else
    check "broken overlap deploy fails" true
fi
direct_after_fail=$(in_client curl -fsS http://11.0.0.1:8080/)
linked_after_fail=$(in_client curl -fsS http://11.0.0.1:9090/get)
ps3=$(ars stack ps ov)
echo "after_fail: direct=$direct_after_fail linked=$linked_after_fail"
check "slot b still serves v2 directly after failed staging" grep -q "^v2@$ip_b$" <<<"$direct_after_fail"
check "slot b still serves v2 via link after failed staging" grep -q "v2@$ip_b$" <<<"$linked_after_fail"
check "ps still shows slot b after failed staging" grep -q "slot b" <<<"$ps3"

log "4. second cutover back to slot a (v2 slot b -> v3 slot a)"
write_stack "v3" '["python3", "-u", "/ov/web.py"]'
rm -f "$work/stop_probe" "$work/probe2.out"
in_client python3 "$work/probe.py" "$work/stop_probe" "$work/probe2.out" &
probe2_pid=$!
sleep 0.2
ars stack up -f "$stackdir/ov.toml" --wait
touch "$work/stop_probe"
wait "$probe2_pid"
cat "$work/probe2.out"
direct_v3=$(in_client curl -fsS http://11.0.0.1:8080/)
linked_v3=$(in_client curl -fsS http://11.0.0.1:9090/get)
echo "direct_v3=$direct_v3  linked_v3=$linked_v3"
check "zero errors on direct + linked probes across B->A cutover" grep -q '^errors=0$' "$work/probe2.out"
check "direct publish returns v3 from slot a" grep -q "^v3@$ip_a$" <<<"$direct_v3"
check "same-stack link returns v3 from slot a" grep -q "v3@$ip_a$" <<<"$linked_v3"
check "old slot b is inactive after B->A cutover" bash -c 'test "$(systemctl is-active arsonist-stack@ov:web:b.service || true)" = inactive'

log "summary: $passed passed, $failed failed"
[ "$failed" -eq 0 ]
