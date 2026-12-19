#!/usr/bin/env python3
"""Listeners and senders for scripts/mesh-netns-test.sh.

  mesh-netns-probe.py serve NAME SPEC...
      SPEC is tcp:PORT or udp:PORT. Logs "NAME PROTO PORT from PEER len N
      tag TAG" for each message (TAG: its first word) and answers
      "NAME saw PEER". sink:PORT takes TCP connections and discards what
      they carry.

  mesh-netns-probe.py bulk HOST PORT [--seconds S] [--streams N] [--tcp-info]
      Sends as much as it can to a sink over N TCP connections for S
      seconds and prints the goodput in Gbit/s; with --tcp-info, then
      "mss M pmtu P": the first connection's segment size, as the kernel
      sends it less TCP options, and path MTU.

  mesh-netns-probe.py send PROTO HOST PORT [--size N] [--df | --no-df]
                      [--tag TAG] [--timeout S] [--from ADDRESS]
      Sends one message of N bytes starting with TAG (for TCP, after
      connecting) and prints the first of:
        saw PEER                       the listener's answer
        unreachable MS from SRC code C [mtu M]
                                       ICMP destination unreachable about
                                       this flow, MS milliseconds after
                                       sending
        error NAME MS                  the socket failed, MS milliseconds in
        silent                         nothing within the timeout

  mesh-netns-probe.py hold HOST PORT [--timeout S]
      Opens a TCP connection to HOST:PORT, a sink, sends a message, and
      prints "held" once HOST has acknowledged it. On SIGUSR1 it sends
      another and prints the first of, MS milliseconds after the signal:
        reset MS                       the connection was reset
        error NAME MS                  it failed otherwise
        silent                         nothing within the timeout

  mesh-netns-probe.py dns ADDRESS NAME=IP...
      A DNS server on ADDRESS, port 53, over UDP: it answers an A query
      for each NAME with IP, gives a known NAME no other record, and
      answers every other name NXDOMAIN. Logs "query TYPE NAME from PEER"
      for each query.

  mesh-netns-probe.py stream HOST PORT [--rate N] [--seconds S] [--size B]
                             [--label L]
      Sends N numbered UDP datagrams of B bytes a second from PORT to
      HOST:PORT for S seconds, and counts those HOST sends it on PORT.
      Prints "streaming" as it starts; "first F" for the first number
      that arrives, which may be past 0 when HOST started first; "gap
      FIRST-LAST" for each run of numbers after it that did not arrive,
      when the next one does; "second T received R" for each second T it
      ran, with "late MS", the most a 10 ms sleep overslept in it, and how
      much this machine's drop counters grew in it: "udperr" UDP's
      InErrors, RcvbufErrors and SndbufErrors, "ethdrop" eth0's rx and tx
      dropped, "backlog" the softnet backlog's drops; and last "sent N
      received R lost L gaps G longest MS ms", MS the longest gap's span
      in sending time. With L, each line starts "ACC L ", as a
      stand-in unit's lines do.
"""

import argparse
import errno
import select
import signal
import socket
import struct
import sys
import threading
import time

IP_MTU_DISCOVER = 10
IP_PMTUDISC_DONT = 0
IP_PMTUDISC_DO = 2


def log(line):
    print(line, flush=True)


def tag_of(data):
    words = data.split(b" ", 1)
    return words[0].decode(errors="replace") if words and words[0] else "-"


def serve_tcp(name, port):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("0.0.0.0", port))
    sock.listen(16)
    while True:
        conn, addr = sock.accept()
        threading.Thread(target=answer_tcp, args=(name, port, conn, addr), daemon=True).start()


def answer_tcp(name, port, conn, addr):
    with conn:
        data = conn.recv(65536)
        if data:
            log(f"{name} tcp {port} from {addr[0]} len {len(data)} tag {tag_of(data)}")
            conn.sendall(f"{name} saw {addr[0]}\n".encode())


def serve_udp(name, port):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("0.0.0.0", port))
    while True:
        data, addr = sock.recvfrom(65536)
        log(f"{name} udp {port} from {addr[0]} len {len(data)} tag {tag_of(data)}")
        try:
            sock.sendto(f"{name} saw {addr[0]}\n".encode(), addr)
        except OSError:
            pass


def serve_sink(_name, port):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("0.0.0.0", port))
    sock.listen(64)
    while True:
        conn, _ = sock.accept()
        threading.Thread(target=drain, args=(conn,), daemon=True).start()


def drain(conn):
    buf = bytearray(1 << 20)
    with conn:
        while conn.recv_into(buf):
            pass


TCP_INFO = 11


def tcp_info(sock):
    """struct tcp_info's tcpi_snd_mss and tcpi_pmtu for SOCK."""
    info = sock.getsockopt(socket.IPPROTO_TCP, TCP_INFO, 104)
    return struct.unpack_from("I", info, 16)[0], struct.unpack_from("I", info, 60)[0]


def bulk(args):
    stop = time.monotonic() + args.seconds
    sent = [0] * args.streams
    info = []

    def stream(i):
        sock = socket.create_connection((args.host, args.port), timeout=5)
        data = memoryview(bytearray(1 << 20))
        with sock:
            while time.monotonic() < stop:
                sent[i] += sock.send(data)
            if i == 0 and args.tcp_info:
                info.extend(tcp_info(sock))

    start = time.monotonic()
    threads = [threading.Thread(target=stream, args=(i,)) for i in range(args.streams)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    extra = f" mss {info[0]} pmtu {info[1]}" if info else ""
    print(f"{sum(sent) * 8 / (time.monotonic() - start) / 1e9:.2f}{extra}")


def serve(name, specs):
    for spec in specs:
        proto, port = spec.split(":")
        target = {"tcp": serve_tcp, "udp": serve_udp, "sink": serve_sink}[proto]
        threading.Thread(target=target, args=(name, int(port)), daemon=True).start()
    log(f"{name} listening")
    while True:
        time.sleep(3600)


def unacked(sock):
    """struct tcp_info's tcpi_unacked for SOCK: segments sent and not yet
    acknowledged."""
    return struct.unpack_from("I", sock.getsockopt(socket.IPPROTO_TCP, TCP_INFO, 104), 24)[0]


def hold(args):
    signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGUSR1})
    sock = socket.create_connection((args.host, args.port), timeout=2)
    sock.sendall(b"hold ")
    deadline = time.monotonic() + 2
    while unacked(sock) and time.monotonic() < deadline:
        time.sleep(0.01)
    log("held")
    signal.sigwait({signal.SIGUSR1})
    start = time.monotonic()
    ms = lambda: f"{(time.monotonic() - start) * 1000:.2f}"
    sock.setblocking(False)
    sock.send(b"more ")
    # A sink never answers, so the socket turns readable only when the
    # connection ends.
    if not select.select([sock], [], [], args.timeout)[0]:
        log("silent")
        return
    try:
        data = sock.recv(1)
        log(f"error {'closed' if not data else 'data'} {ms()}")
    except ConnectionResetError:
        log(f"reset {ms()}")
    except OSError as e:
        log(f"error {errno.errorcode.get(e.errno, e.errno)} {ms()}")


def about_flow(packet, host, port, proto):
    """The (source, code, mtu) of an ICMP destination unreachable quoting a
    packet of ours to HOST:PORT, or None."""
    ihl = (packet[0] & 0x0F) * 4
    icmp = packet[ihl:]
    if len(icmp) < 8 + 20 + 4 or icmp[0] != 3:
        return None
    inner = icmp[8:]
    inner_ihl = (inner[0] & 0x0F) * 4
    if socket.inet_ntoa(inner[16:20]) != host or inner[9] != proto:
        return None
    if len(inner) < inner_ihl + 4 or struct.unpack("!H", inner[inner_ihl + 2 : inner_ihl + 4])[0] != port:
        return None
    mtu = struct.unpack("!H", icmp[6:8])[0]
    return socket.inet_ntoa(packet[12:16]), icmp[1], mtu


def send(args):
    proto = socket.IPPROTO_TCP if args.proto == "tcp" else socket.IPPROTO_UDP
    raw = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
    kind = socket.SOCK_STREAM if args.proto == "tcp" else socket.SOCK_DGRAM
    sock = socket.socket(socket.AF_INET, kind)
    if args.source:
        sock.bind((args.source, 0))
    if args.df is not None:
        mode = IP_PMTUDISC_DO if args.df else IP_PMTUDISC_DONT
        sock.setsockopt(socket.IPPROTO_IP, IP_MTU_DISCOVER, mode)
    message = (args.tag.encode() + b" ").ljust(args.size, b"x")[: args.size]
    sock.setblocking(False)
    start = time.monotonic()
    ms = lambda: f"{(time.monotonic() - start) * 1000:.2f}"
    sent = False
    if kind == socket.SOCK_STREAM:
        sock.connect_ex((args.host, args.port))
    else:
        sock.sendto(message, (args.host, args.port))
        sent = True
    deadline = start + args.timeout
    while time.monotonic() < deadline:
        wants_write = [sock] if kind == socket.SOCK_STREAM and not sent else []
        ready, writable, _ = select.select([raw, sock], wants_write, [], deadline - time.monotonic())
        if raw in ready:
            found = about_flow(raw.recv(65536), args.host, args.port, proto)
            if found:
                src, code, mtu = found
                extra = f" mtu {mtu}" if code == 4 else ""
                print(f"unreachable {ms()} from {src} code {code}{extra}")
                return
        if writable:
            err = sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
            if err:
                continue
            sock.send(message)
            sent = True
        if sock in ready:
            try:
                data = sock.recv(65536)
                print(data.decode().strip() if data else "closed")
                return
            except BlockingIOError:
                continue
            except OSError as e:
                # The ICMP that caused this may still be on its way to the
                # raw socket; give it a moment.
                found = None
                if select.select([raw], [], [], 0.2)[0]:
                    found = about_flow(raw.recv(65536), args.host, args.port, proto)
                if found:
                    src, code, mtu = found
                    extra = f" mtu {mtu}" if code == 4 else ""
                    print(f"unreachable {ms()} from {src} code {code}{extra}")
                else:
                    print(f"error {errno.errorcode.get(e.errno, e.errno)} {ms()}")
                return
    print("silent")


def dns_name(message, at):
    """The dotted name at offset AT of a DNS query, and the offset past
    it. Queries carry no compression pointers."""
    labels = []
    while message[at]:
        length = message[at]
        labels.append(message[at + 1 : at + 1 + length].decode(errors="replace"))
        at += 1 + length
    return ".".join(labels).lower(), at + 1


def dns(address, records):
    """Answers an A query for each NAME=IP of RECORDS, nothing else of a
    NAME, and NXDOMAIN for any name it does not know."""
    table = dict(r.split("=", 1) for r in records)
    types = {1: "A", 5: "CNAME", 16: "TXT", 28: "AAAA", 33: "SRV", 65: "HTTPS"}
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((address, 53))
    log(f"dns listening on {address}")
    while True:
        message, peer = sock.recvfrom(4096)
        try:
            name, end = dns_name(message, 12)
            qtype = struct.unpack("!H", message[end : end + 2])[0]
        except (IndexError, struct.error):
            continue
        log(f"query {types.get(qtype, qtype)} {name} from {peer[0]}")
        answer = b""
        if name in table and qtype == 1:
            answer = struct.pack("!HHHIH", 0xC00C, 1, 1, 60, 4) + socket.inet_aton(table[name])
        # A response, authoritative, recursion asked for and available;
        # NXDOMAIN for a name it does not know.
        flags = 0x8580 | (0 if name in table else 3)
        header = message[:2] + struct.pack("!HHHHH", flags, 1, 1 if answer else 0, 0, 0)
        sock.sendto(header + message[12 : end + 4] + answer, peer)


def drop_counters():
    """UDP's errors, eth0's drops and the softnet backlog's drops, as
    counted since boot, each 0 where it cannot be read."""
    udp = eth = backlog = 0
    try:
        with open("/proc/net/snmp") as f:
            lines = f.read().splitlines()
        rows = [line.split() for line in lines if line.startswith("Udp:")]
        if len(rows) == 2:
            fields = dict(zip(rows[0][1:], (int(x) for x in rows[1][1:])))
            udp = sum(fields.get(k, 0) for k in ("InErrors", "RcvbufErrors", "SndbufErrors"))
    except OSError:
        pass
    for key in ("rx_dropped", "tx_dropped"):
        try:
            with open(f"/sys/class/net/eth0/statistics/{key}") as f:
                eth += int(f.read())
        except (OSError, ValueError):
            pass
    try:
        with open("/proc/net/softnet_stat") as f:
            backlog = sum(int(line.split()[1], 16) for line in f)
    except (OSError, ValueError, IndexError):
        pass
    return udp, eth, backlog


def stream(args):
    """Numbered datagrams to HOST:PORT at a steady rate, while it counts
    those that come back the other way and says which did not arrive."""
    say = log if not args.label else (lambda line: log(f"ACC {args.label} {line}"))
    peer = (socket.gethostbyname(args.host), args.port)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("0.0.0.0", args.port))
    sock.settimeout(0.05)
    interval = 1 / args.rate
    total = int(args.rate * args.seconds)
    start = time.monotonic()
    stop = start + args.seconds
    seen = {"next": None, "received": 0, "gaps": 0, "lost": 0, "longest": 0}
    per_second = {}
    late = {}
    grew = {}
    lock = threading.Lock()

    def oversleep():
        counted, last = drop_counters(), 0
        while time.monotonic() < stop:
            before = time.monotonic()
            time.sleep(0.01)
            second = int(before - start)
            late[second] = max(late.get(second, 0.0), time.monotonic() - before - 0.01)
            if second != last:
                now = drop_counters()
                grew[last] = [b - a for a, b in zip(counted, now)]
                counted, last = now, second

    def receive():
        while time.monotonic() < stop + 2:
            try:
                data, _ = sock.recvfrom(65536)
            except OSError:
                continue
            if len(data) < 8:
                continue
            number = struct.unpack("!Q", data[:8])[0]
            second = int(time.monotonic() - start)
            with lock:
                per_second[second] = per_second.get(second, 0) + 1
                seen["received"] += 1
                if seen["next"] is None:
                    say(f"first {number}")
                    seen["next"] = number
                if number > seen["next"]:
                    missing = number - seen["next"]
                    seen["gaps"] += 1
                    seen["lost"] += missing
                    seen["longest"] = max(seen["longest"], missing)
                    say(f"gap {seen['next']}-{number - 1}")
                seen["next"] = max(seen["next"], number + 1)

    threading.Thread(target=receive, daemon=True).start()
    threading.Thread(target=oversleep, daemon=True).start()
    say("streaming")
    padding = b"x" * max(args.size - 8, 0)
    for number in range(total):
        delay = start + number * interval - time.monotonic()
        if delay > 0:
            time.sleep(delay)
        try:
            sock.sendto(struct.pack("!Q", number) + padding, peer)
        except OSError:
            pass
    time.sleep(2)
    with lock:
        for second in range(int(args.seconds)):
            udp, eth, backlog = grew.get(second, (0, 0, 0))
            say(f"second {second} received {per_second.get(second, 0)} late {late.get(second, 0) * 1000:.0f} "
                f"udperr {udp} ethdrop {eth} backlog {backlog}")
        say(
            f"sent {total} received {seen['received']} lost {seen['lost']} "
            f"gaps {seen['gaps']} longest {seen['longest'] * interval * 1000:.0f} ms"
        )


def main():
    if len(sys.argv) > 2 and sys.argv[1] == "serve":
        serve(sys.argv[2], sys.argv[3:])
    if len(sys.argv) > 2 and sys.argv[1] == "dns":
        dns(sys.argv[2], sys.argv[3:])
    if len(sys.argv) > 1 and sys.argv[1] == "stream":
        parser = argparse.ArgumentParser()
        parser.add_argument("command", choices=["stream"])
        parser.add_argument("host")
        parser.add_argument("port", type=int)
        parser.add_argument("--rate", type=float, default=500)
        parser.add_argument("--seconds", type=float, default=60)
        parser.add_argument("--size", type=int, default=1000)
        parser.add_argument("--label", default="")
        return stream(parser.parse_args())
    if len(sys.argv) > 1 and sys.argv[1] == "hold":
        parser = argparse.ArgumentParser()
        parser.add_argument("command", choices=["hold"])
        parser.add_argument("host")
        parser.add_argument("port", type=int)
        parser.add_argument("--timeout", type=float, default=5)
        return hold(parser.parse_args())
    if len(sys.argv) > 1 and sys.argv[1] == "bulk":
        parser = argparse.ArgumentParser()
        parser.add_argument("command", choices=["bulk"])
        parser.add_argument("host")
        parser.add_argument("port", type=int)
        parser.add_argument("--seconds", type=float, default=8)
        parser.add_argument("--streams", type=int, default=1)
        parser.add_argument("--tcp-info", action="store_true")
        return bulk(parser.parse_args())
    parser = argparse.ArgumentParser()
    parser.add_argument("command", choices=["send"])
    parser.add_argument("proto", choices=["tcp", "udp"])
    parser.add_argument("host")
    parser.add_argument("port", type=int)
    parser.add_argument("--size", type=int, default=64)
    parser.add_argument("--df", dest="df", action="store_true", default=None)
    parser.add_argument("--no-df", dest="df", action="store_false")
    parser.add_argument("--tag", default="probe")
    parser.add_argument("--timeout", type=float, default=2.0)
    parser.add_argument("--from", dest="source")
    send(parser.parse_args())


if __name__ == "__main__":
    main()
