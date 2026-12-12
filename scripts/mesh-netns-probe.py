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
"""

import argparse
import errno
import select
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


def main():
    if len(sys.argv) > 2 and sys.argv[1] == "serve":
        serve(sys.argv[2], sys.argv[3:])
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
