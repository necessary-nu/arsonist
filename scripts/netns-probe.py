#!/usr/bin/env python3
"""TCP and UDP listeners and clients for network namespace tests.

  netns-probe.py serve NAME SPEC...
      SPEC is PROTO:PORT or PROTO:ADDRESS:PORT, PROTO one of tcp, udp,
      tcp6 and udp6. Answers every message with "NAME saw PEER" and logs
      "NAME PROTO PORT from PEER" on standard output for each one.

  netns-probe.py connect PROTO HOST PORT [--source ADDR] [--sport PORT]
                 [--timeout S] [--hold S]
      Sends one message and prints the answer, BLOCKED when none comes in
      time, or REFUSED. With --hold, waits that long on the same connection
      and sends a second message, printing both answers.
"""

import argparse
import socket
import sys
import threading
import time


def family(proto):
    return socket.AF_INET6 if proto.endswith("6") else socket.AF_INET


def peer_ip(addr):
    return addr[0]


def log(line):
    print(line, flush=True)


def serve_tcp(name, proto, host, port):
    sock = socket.socket(family(proto), socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if family(proto) == socket.AF_INET6:
        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    sock.bind((host, port))
    sock.listen(16)
    while True:
        conn, addr = sock.accept()
        threading.Thread(
            target=answer_tcp, args=(name, proto, port, conn, addr), daemon=True
        ).start()


def answer_tcp(name, proto, port, conn, addr):
    with conn:
        while conn.recv(1024):
            log(f"{name} {proto} {port} from {peer_ip(addr)}")
            conn.sendall(f"{name} saw {peer_ip(addr)}\n".encode())


def serve_udp(name, proto, host, port):
    sock = socket.socket(family(proto), socket.SOCK_DGRAM)
    if family(proto) == socket.AF_INET6:
        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    sock.bind((host, port))
    while True:
        _, addr = sock.recvfrom(1024)
        log(f"{name} {proto} {port} from {peer_ip(addr)}")
        try:
            sock.sendto(f"{name} saw {peer_ip(addr)}\n".encode(), addr)
        except OSError:
            pass  # A source with no route back; keep listening.


def serve(name, specs):
    for spec in specs:
        parts = spec.split(":")
        proto, port = parts[0], int(parts[-1])
        host = ":".join(parts[1:-1]) or ("::" if proto.endswith("6") else "0.0.0.0")
        target = serve_tcp if proto.startswith("tcp") else serve_udp
        threading.Thread(target=target, args=(name, proto, host, port), daemon=True).start()
    log(f"{name} listening")
    while True:
        time.sleep(3600)


def exchange(sock, message, timeout, udp_to=None):
    sock.settimeout(timeout)
    if udp_to:
        sock.sendto(message, udp_to)
        return sock.recvfrom(1024)[0].decode().strip()
    sock.sendall(message)
    return sock.recv(1024).decode().strip()


def connect(args):
    fam = socket.AF_INET6 if ":" in args.host else socket.AF_INET
    kind = socket.SOCK_DGRAM if args.proto == "udp" else socket.SOCK_STREAM
    sock = socket.socket(fam, kind)
    if args.source or args.sport:
        sock.bind((args.source or "", args.sport or 0))
    target = (args.host, args.port)
    if "%" in args.host:
        address, interface = args.host.split("%")
        target = (address, args.port, 0, socket.if_nametoindex(interface))
    try:
        if kind == socket.SOCK_STREAM:
            sock.settimeout(args.timeout)
            sock.connect(target)
            udp_to = None
        else:
            udp_to = target
        first = exchange(sock, b"1", args.timeout, udp_to)
        if args.hold is None:
            print(first)
            return
        time.sleep(args.hold)
        second = exchange(sock, b"2", args.timeout, udp_to)
        print(f"{first} / {second}")
    except socket.timeout:
        print("BLOCKED")
    except ConnectionRefusedError:
        print("REFUSED")
    except OSError as e:
        print(f"ERROR {e}")


def main():
    if len(sys.argv) > 2 and sys.argv[1] == "serve":
        serve(sys.argv[2], sys.argv[3:])
    parser = argparse.ArgumentParser()
    parser.add_argument("command", choices=["connect"])
    parser.add_argument("proto", choices=["tcp", "udp"])
    parser.add_argument("host")
    parser.add_argument("port", type=int)
    parser.add_argument("--source")
    parser.add_argument("--sport", type=int)
    parser.add_argument("--timeout", type=float, default=1.5)
    parser.add_argument("--hold", type=float)
    connect(parser.parse_args())


if __name__ == "__main__":
    main()
