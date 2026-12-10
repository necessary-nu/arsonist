#!/usr/bin/env python3
"""A stand-in for the mesh in network namespace tests.

  netns-mesh.py PEER_NETNS LOG

Creates a TUN device arsmesh0 in its own network namespace and another in
PEER_NETNS (a path such as /proc/PID/ns/net), copies every packet each
receives to the other, and logs a line for each to LOG:

  out|in SRC > DST tcp DPORT FLAGS [mss N]
  out|in SRC > DST udp DPORT
  out|in SRC > DST icmp TYPE
  out|in ipv6

"out" is a packet the host routed into its arsmesh0, "in" one the peer
sent towards the host. Unlike the mesh, it forwards whatever it reads,
like a mesh that checks nothing, so that only the host's firewall decides.
Prints "ready" once both devices exist. Needs Python 3.12 or later.
"""

import fcntl
import os
import select
import struct
import sys

TUNSETIFF = 0x400454CA
IFF_TUN = 0x0001
IFF_NO_PI = 0x1000
DEVICE = b"arsmesh0"


def tun():
    fd = os.open("/dev/net/tun", os.O_RDWR)
    fcntl.ioctl(fd, TUNSETIFF, struct.pack("16sH", DEVICE, IFF_TUN | IFF_NO_PI))
    return fd


def mss(options):
    at = 0
    while at < len(options):
        kind = options[at]
        if kind == 0:
            break
        if kind == 1:
            at += 1
            continue
        if at + 1 >= len(options) or options[at + 1] < 2:
            break
        if kind == 2 and options[at + 1] == 4 and at + 4 <= len(options):
            return struct.unpack("!H", options[at + 2 : at + 4])[0]
        at += options[at + 1]
    return None


def describe(packet):
    version = packet[0] >> 4
    if version == 6:
        return "ipv6"
    if version != 4 or len(packet) < 20:
        return f"version {version}"
    header = (packet[0] & 0x0F) * 4
    proto = packet[9]
    addresses = f"{'.'.join(map(str, packet[12:16]))} > {'.'.join(map(str, packet[16:20]))}"
    body = packet[header:]
    if proto == 6 and len(body) >= 20:
        port = struct.unpack("!H", body[2:4])[0]
        flags = "".join(
            name for bit, name in ((0x02, "S"), (0x10, "A"), (0x01, "F"), (0x04, "R")) if body[13] & bit
        )
        size = mss(body[20 : (body[12] >> 4) * 4])
        return f"{addresses} tcp {port} {flags}" + (f" mss {size}" if size else "")
    if proto == 17 and len(body) >= 8:
        return f"{addresses} udp {struct.unpack('!H', body[2:4])[0]}"
    if proto == 1 and body:
        return f"{addresses} icmp {body[0]}"
    return f"{addresses} proto {proto}"


def main():
    peer, log_path = sys.argv[1], sys.argv[2]
    host = tun()
    with open(peer) as namespace:
        os.setns(namespace.fileno(), os.CLONE_NEWNET)
    remote = tun()
    log = open(log_path, "a", buffering=1)
    print("ready", flush=True)
    while True:
        readable, _, _ = select.select([host, remote], [], [])
        for fd in readable:
            packet = os.read(fd, 65536)
            direction, to = ("out", remote) if fd == host else ("in", host)
            log.write(f"{direction} {describe(packet)}\n")
            try:
                os.write(to, packet)
            except OSError:
                pass  # The other device is down.


if __name__ == "__main__":
    main()
