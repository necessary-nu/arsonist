#!/usr/bin/env python3
"""The program every stand-in unit and the builder of stack-acceptance.sh
runs in its guest. It follows a plan file, one directive a line, and
prints what it finds as lines starting "ACC <name>", which the test reads
back from the unit's journal or the builder's output.

  stack-acceptance-unit.py run NAME PLAN
  stack-acceptance-unit.py ready HOST PORT

`ready` exits zero once HOST:PORT accepts a TCP connection, as a ready
command. Plan directives:

  identity                 hostname, /etc/hosts and /run/arsonist/vm.json
  addresses                eth0's IPv4 addresses and the IPv4 routes, as ip
                           shows them, and the address the hostname resolves to
  path HOST                the source address and path MTU of a datagram to HOST
  files PATH...            each file's owner, mode and whether it is read-only
  volume PATH              the volume root's owner and mode, then records
                           this boot in PATH/boots and prints every boot
  env VAR...               the variables' values
  emerg                    prints a line that asks journald for priority 0
  stderr TEXT              TEXT on standard error
  term default|ignore      SIGTERM: say so and die of it (143), or ignore it
  serve SPEC...            netns-probe.py listeners, in the background
  probe LABEL WANT KIND ARGS...
                           KIND saw: netns-probe.py connect ARGS, whose
                           answer must be WANT: NAME@ADDR for "NAME saw
                           ADDR", ADDR "self" for this guest's address and
                           "src" for the address it sends to HOST from, and
                           with --hold, two of them joined by "/"; KIND
                           conn: a TCP handshake to HOST PORT, giving
                           CONNECTED, REFUSED or BLOCKED; KIND resolve: the
                           address HOST resolves to, or UNRESOLVED; KIND
                           http: a GET of URL, giving "HTTP STATUS" or why
                           none came. WANT NOREPLY takes BLOCKED or a send
                           that fails; a WANT ending in "*" takes any answer
                           that starts with the rest. --source takes "self"
                           and names as well as addresses.
  await HOST PORT SECONDS  waits until HOST:PORT accepts a TCP connection
  run CMD...               runs CMD, printing its exit status
  background CMD...        starts CMD and goes on; what CMD prints goes
                           out as it prints it, with this program's own
  say TEXT                 prints TEXT
  sleep SECONDS
  exit CODE
  wait                     sleeps until a signal ends the process
"""

import importlib.util
import json
import os
import signal
import socket
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
NAME = "unit"


def say(*parts):
    print("ACC", NAME, *parts, flush=True)


def load_probe():
    spec = importlib.util.spec_from_file_location("probe", os.path.join(HERE, "netns-probe.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def own_address():
    """The address this guest's default route sends from."""
    return source_to("12.0.0.1")


def source_to(host):
    """The address this guest sends a datagram to HOST from."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.connect((host, 9))
        return s.getsockname()[0]


def address(text):
    """An address given as one, as a name, or as "self"."""
    return own_address() if text == "self" else socket.gethostbyname(text)


def identity(_args):
    say("HOSTNAME", socket.gethostname())
    with open("/etc/hosts") as f:
        for line in f:
            if line.strip() and not line.startswith("#"):
                say("HOSTS", " ".join(line.split()))
    try:
        with open("/run/arsonist/vm.json") as f:
            say("VMJSON", json.dumps(json.load(f), sort_keys=True))
    except OSError as e:
        say("VMJSON", f"unreadable: {e}")


def addresses(_args):
    for argv, what in (
        (["ip", "-4", "-o", "addr", "show", "dev", "eth0"], "ADDR"),
        (["ip", "-4", "route", "show"], "ROUTE"),
    ):
        out = subprocess.run(argv, capture_output=True, text=True)
        for line in out.stdout.splitlines() or [out.stderr.strip()]:
            say(what, " ".join(line.split()))
    try:
        say("HOSTNAME-ADDRESS", socket.gethostbyname(socket.gethostname()))
    except OSError as e:
        say("HOSTNAME-ADDRESS", f"unresolved: {e}")


IP_MTU = 14


def path(args):
    """The source and route MTU the kernel picks for HOST, as a connected
    datagram socket reports them."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.connect((address(args[0]), 9))
        mtu = s.getsockopt(socket.IPPROTO_IP, IP_MTU)
        say("PATH", args[0], f"src={s.getsockname()[0]}", f"mtu={mtu}")


def read_only(path):
    """Whether the mount PATH is on is read-only, from mountinfo."""
    best, options = "", ""
    with open("/proc/self/mountinfo") as f:
        for line in f:
            fields = line.split()
            mount_point = fields[4]
            prefix = mount_point.rstrip("/") + "/"
            if (path == mount_point or path.startswith(prefix)) and len(mount_point) >= len(best):
                best, options = mount_point, fields[5]
    return "ro" in options.split(","), best


def files(paths):
    for path in paths:
        try:
            st = os.stat(path)
        except OSError as e:
            say("FILE", path, f"missing: {e.strerror}")
            continue
        ro, mount = read_only(path)
        try:
            with open(path, "a"):
                pass
            writable = "yes"
        except OSError as e:
            writable = f"no({e.strerror})"
        say(
            "FILE",
            path,
            f"owner={st.st_uid}:{st.st_gid}",
            f"mode={st.st_mode & 0o7777:04o}",
            f"mount={mount}",
            f"ro={'yes' if ro else 'no'}",
            f"writable={writable}",
        )


def volume(args):
    path = args[0]
    st = os.stat(path)
    say("VOLUME-ROOT", path, f"owner={st.st_uid}:{st.st_gid}", f"mode={st.st_mode & 0o7777:04o}")
    boots = os.path.join(path, "boots")
    try:
        with open("/run/arsonist/vm.json") as f:
            image = json.load(f).get("image", "?")
    except (OSError, ValueError):
        image = "?"
    stamp = f"{int(time.time())}-{os.getpid()}-{image.rsplit('@', 1)[-1][7:19]}"
    with open(boots, "a") as f:
        f.write(stamp + "\n")
        f.flush()
        os.fsync(f.fileno())
    with open(boots) as f:
        history = [line.strip() for line in f if line.strip()]
    say("VOLUME", path, f"this={stamp}", f"boots={len(history)}", "history=" + ",".join(history))


def env(names):
    for name in names:
        say("ENV", f"{name}={os.environ.get(name, '<unset>')}")


def term(args):
    if args[0] == "ignore":
        signal.signal(signal.SIGTERM, lambda *_: say("SIGTERM", "ignored"))
        return

    def die(*_):
        say("SIGTERM", "exiting by the signal")
        signal.signal(signal.SIGTERM, signal.SIG_DFL)
        os.kill(os.getpid(), signal.SIGTERM)

    signal.signal(signal.SIGTERM, die)


PROBE = None


def serve(specs):
    for spec in specs:
        parts = spec.split(":")
        proto, port = parts[0], int(parts[-1])
        host = ":".join(parts[1:-1]) or ("::" if proto.endswith("6") else "0.0.0.0")
        target = PROBE.serve_tcp if proto.startswith("tcp") else PROBE.serve_udp
        threading.Thread(target=target, args=(NAME, proto, host, port), daemon=True).start()
    time.sleep(0.2)
    say("LISTENING", " ".join(specs))


def handshake(host, port, source=None, timeout=1.5):
    fam = socket.AF_INET6 if ":" in host else socket.AF_INET
    with socket.socket(fam, socket.SOCK_STREAM) as s:
        if source:
            s.bind((source, 0))
        s.settimeout(timeout)
        try:
            s.connect((host, int(port)))
            return "CONNECTED"
        except socket.timeout:
            return "BLOCKED"
        except ConnectionRefusedError:
            return "REFUSED"
        except OSError as e:
            return f"ERROR {e.strerror}"


def saw(args):
    args = list(args)
    if "--source" in args:
        i = args.index("--source") + 1
        args[i] = address(args[i])
    out = subprocess.run(
        [sys.executable, "-I", os.path.join(HERE, "netns-probe.py"), "connect", *args],
        capture_output=True,
        text=True,
    )
    return (out.stdout.strip() or out.stderr.strip() or "nothing").replace("\n", " / ")


def resolve(args):
    try:
        return socket.gethostbyname(args[0])
    except OSError:
        return "UNRESOLVED"


def http(args):
    import urllib.error
    import urllib.request

    try:
        with urllib.request.urlopen(args[0], timeout=3) as r:
            status, body = r.status, r.read(200)
    except urllib.error.HTTPError as e:
        status, body = e.code, e.read(200)
    except (socket.timeout, TimeoutError):
        return "BLOCKED"
    except urllib.error.URLError as e:
        if isinstance(e.reason, (socket.timeout, TimeoutError)):
            return "BLOCKED"
        if isinstance(e.reason, ConnectionRefusedError):
            return "REFUSED"
        return f"ERROR {e.reason}"
    say("HTTP", args[0], status, body.decode(errors="replace").replace("\n", " "))
    return f"HTTP {status}"


def seen(want, host):
    """What netns-probe.py answers for a WANT of NAME@ADDR."""
    name, addr = want.split("@", 1)
    if addr == "self":
        addr = own_address()
    elif addr == "src":
        addr = source_to(socket.gethostbyname(host))
    return f"{name} saw {addr}"


def probe(args):
    label, want, kind, rest = args[0], args[1], args[2], args[3:]
    if kind == "saw":
        got = saw(rest)
    elif kind == "conn":
        source = address(rest[rest.index("--source") + 1]) if "--source" in rest else None
        got = handshake(rest[0], rest[1], source)
    elif kind == "http":
        got = http(rest)
    else:
        got = resolve(rest)
    if "@" in want:
        expected = " / ".join(seen(w, rest[1]) for w in want.split("/"))
    else:
        expected = want
    if want == "NOREPLY":
        ok = got == "BLOCKED" or got.startswith("ERROR")
    elif want.endswith("*"):
        ok = got.startswith(want[:-1])
    else:
        ok = got == expected
    say("PROBE", label, "PASS" if ok else "FAIL", f"got={got!r}", f"want={expected!r}")


def await_port(args):
    host, port, seconds = args[0], args[1], float(args[2])
    start = time.monotonic()
    while True:
        got = handshake(host, port, timeout=1)
        waited = time.monotonic() - start
        if got == "CONNECTED":
            say("AWAITED", host, port, f"after {waited:.0f}s")
            return
        if waited > seconds:
            say("AWAIT-TIMEOUT", host, port, got)
            return
        time.sleep(1)


def run(args):
    out = subprocess.run(args, capture_output=True, text=True)
    detail = (out.stderr or out.stdout).strip().replace("\n", " / ")
    say("RUN", " ".join(args), f"=> {out.returncode}", detail)


def main():
    global NAME, PROBE
    if sys.argv[1] == "ready":
        sys.exit(0 if handshake(sys.argv[2], sys.argv[3]) == "CONNECTED" else 1)
    NAME = sys.argv[2]
    PROBE = load_probe()
    PROBE.log = lambda line: print("ACC", line, flush=True)
    say("START", f"pid={os.getpid()}", f"uid={os.getuid()}", f"argv={sys.argv!r}")
    with open(sys.argv[3]) as f:
        plan = [line.split() for line in f if line.strip() and not line.lstrip().startswith("#")]
    for directive, *args in plan:
        if directive == "identity":
            identity(args)
        elif directive == "addresses":
            addresses(args)
        elif directive == "path":
            path(args)
        elif directive == "await":
            await_port(args)
        elif directive == "files":
            files(args)
        elif directive == "volume":
            volume(args)
        elif directive == "env":
            env(args)
        elif directive == "emerg":
            print(f"<0>ACC {NAME} EMERG asks for priority 0", flush=True)
        elif directive == "stderr":
            print("ACC", NAME, *args, file=sys.stderr, flush=True)
        elif directive == "term":
            term(args)
        elif directive == "serve":
            serve(args)
        elif directive == "probe":
            probe(args)
        elif directive == "run":
            run(args)
        elif directive == "background":
            subprocess.Popen(args)
        elif directive == "say":
            say(*args)
        elif directive == "sleep":
            time.sleep(float(args[0]))
        elif directive == "exit":
            say("EXIT", args[0])
            sys.exit(int(args[0]))
        elif directive == "wait":
            say("WAITING")
            while True:
                signal.pause()
        else:
            say("UNKNOWN", directive)
    say("DONE")


if __name__ == "__main__":
    main()
