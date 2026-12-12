#!/usr/bin/env python3
"""What stack-acceptance.sh measures and reads on the host, as it runs
it, as root, with python3 -I:

  stack-acceptance-host.py lock-window RUNLOCK PID UNIT
  stack-acceptance-host.py taker IMAGE PID HOLDER TAKER JAIL
  stack-acceptance-host.py held-lock RUNLOCK PID HOLDER TAKER JAIL IMAGE BOOT_ID
  stack-acceptance-host.py events                  (journal JSON on stdin)
  stack-acceptance-host.py check CHECK EVENTS [ARG...]
  stack-acceptance-host.py processes ROOT PROBE NETNS_INODES
  stack-acceptance-host.py descendants PID
  stack-acceptance-host.py snapshot

The first three SIGKILL a unit's supervisor and time its Firecracker, PID,
against its run lock and a shared volume; each prints lines the script
reads back. `events` turns journal entries into "UNIT EPOCH MESSAGE"
lines, and `check` reads those and prints "PASS WHAT (DETAIL)",
"FAIL WHAT :: DETAIL" and "NOTE TEXT" lines. `snapshot` prints, one
sorted line each, what a confined run must leave as it found it on the
host, for a diff of one taken before the run and one after.
"""

import ctypes
import fcntl
import hashlib
import json
import os
import re
import subprocess
import sys
import time

SYS_PIDFD_GETFD = 438


def alive(fc):
    """Whether Firecracker PID still runs, as far as writing a volume
    goes: while any of its threads holds its descriptors. The leader may
    turn zombie while vCPU threads still exit, and KVM's NX huge page
    recovery worker, a thread of the process with no descriptors,
    outlives them."""
    try:
        tasks = os.listdir(f"/proc/{fc}/task")
    except OSError:
        return False
    for task in tasks:
        try:
            if stat_of(f"/proc/{fc}/task/{task}")[1] not in ("Z", "X") and os.listdir(
                f"/proc/{fc}/task/{task}/fd"
            ):
                return True
        except OSError:
            pass
    return False


def stat_of(proc):
    """(comm, state, ppid) of a /proc/PID or /proc/PID/task/TID."""
    with open(f"{proc}/stat") as f:
        head, rest = f.read().rsplit(")", 1)
    fields = rest.split()
    return head.split("(", 1)[1], fields[0], int(fields[1])


def threads(fc):
    left = []
    try:
        tasks = os.listdir(f"/proc/{fc}/task")
    except OSError:
        tasks = []
    for task in tasks:
        try:
            comm, state, _ = stat_of(f"/proc/{fc}/task/{task}")
            if state not in ("Z", "X"):
                left.append(f"{comm} ({len(os.listdir(f'/proc/{fc}/task/{task}/fd'))} fds)")
        except OSError:
            pass
    return ", ".join(left) or "none"


def kill_supervisor(unit):
    subprocess.run(["systemctl", "kill", "--kill-whom=main", "--signal=SIGKILL", unit], check=True)


def attached(jail, ino):
    """Whether the unit's jail holds a link to the volume image ino."""
    try:
        return os.stat(os.path.join(jail, "vol-00.img")).st_ino == ino
    except OSError:
        return False


def ms(t):
    return "never" if t is None else f"{t * 1000:.1f}ms"


def lock_window(lock_path, fc, unit):
    """SIGKILLs UNIT's supervisor, then times when its run lock frees and
    when Firecracker is gone. The supervisor hands the run lock to
    Firecracker, so it should free only once Firecracker is gone."""
    fd = os.open(lock_path, os.O_RDONLY)
    try:
        fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
        print("A-UNEXPECTED the run lock was free before the kill")
        return
    except BlockingIOError:
        pass
    stdin_is_lock = os.stat(f"/proc/{fc}/fd/0").st_ino == os.fstat(fd).st_ino
    print(f"A firecracker pid {fc}, alive {alive(fc)}, its standard input is the run lock: {stdin_is_lock}")
    t0 = time.monotonic()
    kill_supervisor(unit)
    lock_free = fc_gone = alive_at_lock = None
    threads_at_lock = ""
    while time.monotonic() - t0 < 60 and (lock_free is None or fc_gone is None):
        if lock_free is None:
            try:
                fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
                lock_free = time.monotonic() - t0
                alive_at_lock, threads_at_lock = alive(fc), threads(fc)
                fcntl.flock(fd, fcntl.LOCK_UN)
            except BlockingIOError:
                pass
        if fc_gone is None and not alive(fc):
            fc_gone = time.monotonic() - t0
        time.sleep(0.0002)
    print(f"A run lock free after {ms(lock_free)}, firecracker gone after {ms(fc_gone)}, "
          f"firecracker alive when the run lock freed: {alive_at_lock}; its threads then: {threads_at_lock}")


def taker(image, fc, holder, taker_unit, jail):
    """SIGKILLs HOLDER's supervisor and starts TAKER at once, then times
    when HOLDER's Firecracker is gone and when TAKER attaches IMAGE."""
    ino = os.stat(image).st_ino
    t0 = time.monotonic()
    kill_supervisor(holder)
    subprocess.run(["systemctl", "start", "--no-block", taker_unit], check=True)
    fc_gone = taken = None
    while time.monotonic() - t0 < 60 and (fc_gone is None or taken is None):
        if fc_gone is None and not alive(fc):
            fc_gone = time.monotonic() - t0
        if taken is None and attached(jail, ino):
            taken = time.monotonic() - t0
        time.sleep(0.0005)
    print(f"B with taker started at the kill: holder's firecracker gone after {ms(fc_gone)}, "
          f"taker attached the volume after {ms(taken)}")
    print("B taker attached the volume while holder's Firecracker ran:",
          taken is not None and (fc_gone is None or taken < fc_gone))


def held_lock(lock_path, fc, holder, taker_unit, jail, image, boot_id_path):
    """The run lock outlives a killed supervisor only for as long as its
    Firecracker runs, a few milliseconds under systemd, too short to see
    a second supervisor or TAKER turned away. So this takes a copy of
    Firecracker's standard input, the run lock's open file, as a
    Firecracker that outlived its supervisor would hold it; SIGKILLs
    HOLDER's supervisor; once that Firecracker is gone starts HOLDER again
    and TAKER; watches for 10 s whether HOLDER boots again (BOOT_ID
    changes) or TAKER attaches IMAGE; then stops HOLDER, lets the copy go
    and times TAKER's attach."""
    libc = ctypes.CDLL(None, use_errno=True)
    ino = os.stat(image).st_ino

    def boot_id():
        try:
            with open(boot_id_path) as f:
                return f.read().strip()
        except OSError:
            return None

    def lock_held():
        fd = os.open(lock_path, os.O_RDONLY)
        try:
            fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
            return False
        except BlockingIOError:
            return True
        finally:
            os.close(fd)

    pidfd = os.pidfd_open(int(fc))
    copy = libc.syscall(SYS_PIDFD_GETFD, pidfd, 0, 0)
    os.close(pidfd)
    if copy < 0:
        print("C-FAIL pidfd_getfd:", os.strerror(ctypes.get_errno()))
        return
    print(f"C the copy is of the run lock: {os.fstat(copy).st_ino == os.stat(lock_path).st_ino}")
    first_boot = boot_id()
    t0 = time.monotonic()
    kill_supervisor(holder)
    while alive(fc) and time.monotonic() - t0 < 30:
        time.sleep(0.001)
    print(f"C holder's firecracker gone after {ms(time.monotonic() - t0)}; "
          f"the run lock still held, by the copy alone: {lock_held()}")
    subprocess.run(["systemctl", "start", "--no-block", holder], check=True)
    subprocess.run(["systemctl", "start", "--no-block", taker_unit], check=True)
    t1 = time.monotonic()
    taken = booted = None
    while time.monotonic() - t1 < 10:
        if taken is None and attached(jail, ino):
            taken = time.monotonic() - t1
        if booted is None and boot_id() != first_boot:
            booted = time.monotonic() - t1
        time.sleep(0.005)
    print(f"C while the copy held the run lock 10 s: taker attached: {taken is not None}, "
          f"holder booted again: {booted is not None}")
    subprocess.run(["systemctl", "stop", holder], check=True)
    t2 = time.monotonic()
    os.close(copy)
    while time.monotonic() - t2 < 30 and not attached(jail, ino):
        time.sleep(0.001)
    print(f"C once the copy let go, taker attached: {attached(jail, ino)}, "
          f"after {(time.monotonic() - t2) * 1000:.0f}ms")


def events():
    """Journal JSON on stdin as "UNIT EPOCH MESSAGE" lines, UNIT without
    its stack and .service, systemd's own lines about a unit included."""
    for line in sys.stdin:
        e = json.loads(line)
        m = e.get("MESSAGE")
        if not isinstance(m, str):
            continue
        unit = (e.get("UNIT") or e.get("_SYSTEMD_UNIT", "?")).split(":", 1)[-1].removesuffix(".service")
        print(unit, int(e["__REALTIME_TIMESTAMP"]) / 1e6, m.replace("\n", " "))


class Events:
    def __init__(self, path):
        self.ev = []
        with open(path) as f:
            for line in f:
                unit, t, msg = (line.rstrip("\n").split(" ", 2) + [""])[:3]
                self.ev.append((unit, float(t), msg))

    def times(self, unit, pattern):
        return [t for u, t, m in self.ev if u == unit and re.search(pattern, m)]

    def first(self, unit, pattern):
        found = self.times(unit, pattern)
        return found[0] if found else None

    def line(self, unit, pattern):
        return next((m for u, t, m in self.ev if u == unit and re.search(pattern, m)), "")


def verdict(ok, what, detail):
    print(f"PASS {what} ({detail})" if ok else f"FAIL {what} :: {detail}")


def secs(t):
    return "never" if t is None else f"{t:.2f}s"


def since(t, t0):
    return secs(t - t0 if t is not None and t0 is not None else None)


def check_order(ev, returned):
    """Readiness and completion order during `stack up --wait`, from the
    supervisors' own lines, in an `events` file of acc's units."""
    seen = {}
    for unit, t, msg in ev.ev:
        m = re.search(r"\bacc:([a-z-]+): (booting|ready|exiting \d+)", msg)
        if m:
            seen.setdefault((m.group(1), m.group(2).split()[0]), t)
    for what, u1, w1, u2, w2 in [
        ("fdb ready before fdb-init boots", "fdb", "ready", "fdb-init", "booting"),
        ("fdb ready before server boots", "fdb", "ready", "server", "booting"),
        ("garage ready before server boots", "garage", "ready", "server", "booting"),
        ("fdb-init completed before server boots", "fdb-init", "exiting", "server", "booting"),
        ("server ready before ui boots", "server", "ready", "ui", "booting"),
        ("server ready before probe boots", "server", "ready", "probe", "booting"),
    ]:
        a, b = seen.get((u1, w1)), seen.get((u2, w2))
        verdict(a is not None and b is not None and a <= b, what, f"{u1} {w1} {a} / {u2} {w2} {b}")
    last = max([t for (u, w), t in seen.items() if w in ("ready", "exiting")] or [0])
    verdict(last <= float(returned), "stack up --wait returned after every ready and job exit",
            f"last {last:.3f} returned {float(returned):.3f}")


def check_slowready(ev):
    """A ready command attempt that hangs is killed after attempt_secs
    (3) and the next one runs until one succeeds; gated, started ignoring
    its dependencies, boots once slowready is ready and not before."""
    up = ev.first("slowready", r"^ACC slowready up")
    kills = ev.times("slowready", r"^warning: ready command: still running after 3s; killing it")
    ready = ev.first("slowready", r"accx:slowready: ready$")
    waiting = ev.first("gated", r"accx:gated: waiting to boot until accx:slowready to be ready")
    booted = ev.first("gated", r"accx:gated: booting")
    rel = " ".join(f"{t - up:.1f}" for t in kills) if up else "?"
    gaps = [b - a for a, b in zip(kills, kills[1:])]
    verdict(len(kills) >= 3 and all(2.5 <= g <= 3.6 for g in gaps),
            "ready attempts: a hung attempt is killed after attempt_secs (3), and the next one runs",
            f"init killed attempts at {rel}s after the process started")
    starts = [float(x) for x in ev.line("slowready", r"^ACC slowready ATTEMPTS").split()[3:]]
    sgaps = [b - a for a, b in zip(starts, starts[1:])]
    verdict(len(starts) == len(kills) + 1 and all(2.5 <= g <= 3.6 for g in sgaps),
            "ready attempts: attempts began 3 s apart, the last one succeeding",
            f"attempts began at {' '.join(f'{s - starts[0]:.2f}' for s in starts)}s")
    left = ev.line("slowready", r"^ACC slowready HUNG-LEFT")
    verdict(left == "ACC slowready HUNG-LEFT 0", "ready attempts: no process of a killed attempt is left",
            left or "no HUNG-LEFT line")
    verdict(ready is not None and up is not None and 10 <= ready - up < 90,
            "ready attempts: ready once an attempt could succeed, within timeout_secs",
            f"ready {since(ready, up)} after the process started")
    verdict(waiting is not None and (ready is None or waiting < ready),
            "after gate: gated, started ignoring dependencies, waits for slowready to be ready",
            ev.line("gated", r"waiting to boot") or "no wait logged")
    verdict(booted is not None and ready is not None and ready <= booted < ready + 3,
            "after gate: gated boots once slowready is ready, and not before",
            f"slowready ready at {since(ready, up)}, gated booting at {since(booted, up)}")


def check_hung(ev):
    """A ready command that always hangs is retried until timeout_secs."""
    up = ev.first("hung", r"^ACC hung up")
    gave_up = ev.first("hung", r"accx:hung: not ready in time")
    kills = [t for t in ev.times("hung", r"^warning: ready command: still running after 2s; killing it")
             if gave_up is None or t < gave_up]
    rel = " ".join(f"{t - up:.1f}" for t in kills) if up else "?"
    verdict(gave_up is not None and len(kills) >= 3,
            "ready attempts: a ready command that always hangs is retried until timeout_secs (10)",
            f"{len(kills)} attempts killed, at {rel}s; not ready in time at {since(gave_up, up)}")
    verdict(bool(ev.line("hung", r"accx:hung: exiting 69$")), "ready attempts: then stopped as a failed start (69)",
            ev.line("hung", r"accx:hung: exiting") or "no exit")


def check_nocmd(ev):
    """A stack job whose command is not on PATH fails as a shell would
    report it, at once."""
    booting = ev.first("nocmd", r"accx:nocmd: booting")
    exiting = ev.first("nocmd", r"accx:nocmd: exiting")
    verdict(bool(ev.line("nocmd", r"accx:nocmd: exiting 127$")),
            "stack job whose command is not on PATH exits 127", ev.line("nocmd", r"exiting") or "no exit")
    reason = r"^arsonist init: no-such-command is not on the image's PATH$"
    verdict(bool(ev.line("nocmd", reason)), "stack job whose command is not on PATH: the reason in its journal",
            ev.line("nocmd", reason) or ev.line("nocmd", r"no-such-command") or "no reason logged")
    verdict(booting is not None and exiting is not None and exiting - booting < 15,
            "stack job whose command is not on PATH fails promptly", f"exiting {since(exiting, booting)} after booting")


def check_wind_down(ev):
    """Init resets the VM as soon as nothing is left of the process,
    waiting the 2 s grace only for a process that outlives SIGTERM."""
    def span(unit):
        done, exiting = ev.first(unit, rf"^ACC {unit} done"), ev.first(unit, rf"accx:{unit}: exiting 0$")
        return exiting - done if done is not None and exiting is not None else None
    quick, lingering = span("quick"), span("lingering")
    print(f"NOTE wind-down: from the job's last line to its supervisor exiting: quick {secs(quick)}, "
          f"lingering {secs(lingering)}")
    verdict(quick is not None and quick < 1.5,
            "wind-down: a job that leaves nothing behind ends without a fixed 2 s", secs(quick))
    verdict(lingering is not None and quick is not None and 1.5 <= lingering - quick < 3.5,
            "wind-down: a process left that ignores SIGTERM holds it for the 2 s grace, no longer",
            f"lingering {secs(lingering)}, quick {secs(quick)}")


CHECKS = {
    "order": check_order,
    "slowready": check_slowready,
    "hung": check_hung,
    "nocmd": check_nocmd,
    "wind-down": check_wind_down,
}


def processes(root, probe, nets):
    """Every process still running that the harness may have started:
    anything in its network namespaces, NETS, which Firecracker in its
    jail is found by alone; anything whose executable lies under ROOT;
    and its probe listeners. Not a command line that merely names ROOT,
    such as a tail of the results. This process and those it runs under,
    the harness among them, aside."""
    root = root.rstrip("/") + "/"
    nets = set(filter(None, nets.split(",")))
    mine, pid = set(), os.getpid()
    while pid > 1:
        mine.add(pid)
        pid = stat_of(f"/proc/{pid}")[2]
    for pid in filter(str.isdigit, os.listdir("/proc")):
        if int(pid) in mine:
            continue
        try:
            with open(f"/proc/{pid}/cmdline", "rb") as f:
                cmd = f.read().replace(b"\0", b" ").decode(errors="replace").strip()
            exe = os.readlink(f"/proc/{pid}/exe") + "/"
            net = str(os.stat(f"/proc/{pid}/ns/net").st_ino)
        except OSError:
            continue
        if net in nets or exe.startswith(root) or probe in cmd:
            print(pid, cmd[:200])


def descendants(top):
    children = {}
    for pid in filter(str.isdigit, os.listdir("/proc")):
        try:
            children.setdefault(stat_of(f"/proc/{pid}")[2], []).append(pid)
        except OSError:
            continue
    todo, found = [top], []
    while todo:
        for child in children.get(int(todo.pop()), []):
            found.append(child)
            todo.append(child)
    print(" ".join(found))


def run_out(*cmd):
    """COMMAND's standard output, or "" when it fails or is missing."""
    try:
        return subprocess.run(cmd, capture_output=True, text=True, check=False).stdout
    except OSError:
        return ""


def ip_json(*args):
    try:
        return json.loads(run_out("ip", "-d", "-j", *args) or "[]")
    except ValueError:
        return []


def file_sum(path):
    try:
        with open(path, "rb") as f:
            return hashlib.sha256(f.read()).hexdigest()[:16]
    except OSError as e:
        return f"unreadable ({e.strerror})"


def tree(root):
    """Every entry under ROOT: a link's target, a file's mode and digest,
    a directory as such."""
    for d, dirs, files in os.walk(root):
        dirs.sort()
        for name in sorted(dirs + files):
            p = os.path.join(d, name)
            if os.path.islink(p):
                yield f"{p} -> {os.readlink(p)}"
            elif os.path.isfile(p):
                yield f"{p} {oct(os.lstat(p).st_mode & 0o7777)} {file_sum(p)}"
            elif os.path.isdir(p):
                yield f"{p}/"
            else:
                yield f"{p} (special)"


# Counters the kernel moves on its own.
VOLATILE_SYSCTLS = ("/proc/sys/net/netfilter/nf_conntrack_count",)


def snapshot():
    """The host's own network namespace (links, addresses, routes, rules,
    the nftables ruleset without counters, net sysctls), the network
    namespaces, the systemd unit trees in /etc and /run and the units
    systemd has loaded, accounts, mounts, kernel modules, cgroups, and
    what lies in /var/tmp, /usr/local/bin and /usr/local/sbin."""
    out = []
    for link in ip_json("link", "show"):
        info = link.get("linkinfo", {})
        out.append(" ".join(str(x) for x in (
            "link", link.get("ifname"), "mtu", link.get("mtu"), "master", link.get("master", "-"),
            "kind", info.get("info_kind", "-"), "flags", ",".join(sorted(link.get("flags", []))))))
    for link in ip_json("addr", "show"):
        for a in link.get("addr_info", []):
            out.append(f"addr {link.get('ifname')} {a.get('local')}/{a.get('prefixlen')}")
    for family in ("-4", "-6"):
        for r in ip_json(family, "route", "show", "table", "all"):
            r.pop("expires", None)
            out.append(f"route {family} {json.dumps(r, sort_keys=True)}")
        for r in ip_json(family, "rule", "show"):
            out.append(f"rule {family} {json.dumps(r, sort_keys=True)}")
    where = []
    for line in run_out("nft", "-s", "list", "ruleset").splitlines():
        line = " ".join(line.split())
        if line.endswith("{"):
            where.append(line[:-1].strip())
        elif line == "}":
            where = where[:-1]
        elif line:
            out.append(f"nft {' / '.join(where)}: {line}")
    for d, _, files in os.walk("/proc/sys/net"):
        for name in files:
            p = os.path.join(d, name)
            if p in VOLATILE_SYSCTLS:
                continue
            try:
                with open(p) as f:
                    out.append(f"sysctl {p[len('/proc/sys/'):]} = {' '.join(f.read().split())}")
            except OSError:
                pass
    out.extend(f"netns {n}" for n in run_out("ip", "netns", "list").split("\n") if n)
    try:
        out.extend(f"run/netns {n}" for n in os.listdir("/run/netns"))
    except OSError:
        pass
    for root in ("/etc/systemd/system", "/run/systemd/system"):
        out.extend(f"unitfile {line}" for line in tree(root))
    for line in run_out("systemctl", "list-units", "--all", "--plain", "--no-legend").splitlines():
        unit = line.split()[0] if line.split() else ""
        if re.search(r"arson|arsacc|firecracker|openbao|iroh", unit):
            out.append(f"unit {line}")
    for path in ("/etc/passwd", "/etc/group", "/etc/shadow", "/etc/gshadow", "/etc/subuid", "/etc/subgid"):
        out.append(f"accounts {path} {file_sum(path)}")
    with open("/proc/self/mountinfo") as f:
        for line in f:
            fields = line.split()
            point, fstype = fields[4], fields[fields.index("-") + 1]
            if not point.startswith(("/var/lib/docker", "/run/docker")):
                out.append(f"mount {point} {fstype}")
    with open("/proc/modules") as f:
        out.extend(f"module {line.split()[0]}" for line in f)
    for d, dirs, _ in os.walk("/sys/fs/cgroup"):
        rel = d[len("/sys/fs/cgroup"):] or "/"
        if re.search(r"arson|firecracker|jailer|openbao|iroh", rel):
            out.append(f"cgroup {rel}")
        if rel.count("/") >= 3:
            dirs.clear()
    for root in ("/var/tmp", "/usr/local/bin", "/usr/local/sbin"):
        try:
            out.extend(f"dir {root}/{n}" for n in os.listdir(root))
        except OSError:
            pass
    for line in sorted(set(out)):
        print(line)


def main():
    command, args = sys.argv[1], sys.argv[2:]
    if command == "lock-window":
        lock_window(*args)
    elif command == "taker":
        taker(*args)
    elif command == "held-lock":
        held_lock(*args)
    elif command == "events":
        events()
    elif command == "check":
        CHECKS[args[0]](Events(args[1]), *args[2:])
    elif command == "processes":
        processes(*args)
    elif command == "descendants":
        descendants(*args)
    elif command == "snapshot":
        snapshot()
    else:
        sys.exit(f"unknown command {command}")


if __name__ == "__main__":
    main()
