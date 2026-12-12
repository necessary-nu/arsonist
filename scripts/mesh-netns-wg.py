#!/usr/bin/env python3
"""Kernel WireGuard over generic netlink, for scripts/mesh-wireguard-netns-test.sh,
which has no wireguard-tools.

  mesh-netns-wg.py show [DEVICE]
      Prints the device as JSON: its public key and port, and each peer's
      public key, endpoint, last handshake (seconds since the epoch, 0 for
      none), bytes received and sent, keepalive and allowed addresses.
      Never its private key.

  mesh-netns-wg.py private-key [DEVICE]
      Prints the device's private key in hex, so that the harness can look
      for it where it must not be.

  mesh-netns-wg.py allow DEVICE PEER_KEY CIDR
      Adds CIDR to the allowed addresses of the peer with public key
      PEER_KEY (hex), as a peer that does not play by the rules would.

  mesh-netns-wg.py scan PID KEY
      Counts the copies of KEY (hex) in the readable memory of process PID.

  mesh-netns-wg.py files KEY PATH...
      Lists the files under PATH that hold KEY (hex), raw, in hex or in
      base64, as `wg` and wg-quick write keys.
"""

import base64
import json
import os
import re
import socket
import struct
import sys

NETLINK_GENERIC = 16
NLM_F_REQUEST, NLM_F_ACK, NLM_F_DUMP = 1, 4, 0x300
NLMSG_ERROR, NLMSG_DONE = 2, 3
NLA_F_NESTED = 0x8000
GENL_ID_CTRL, CTRL_CMD_GETFAMILY, CTRL_ATTR_FAMILY_ID, CTRL_ATTR_FAMILY_NAME = 0x10, 3, 1, 2
WG_CMD_GET_DEVICE, WG_CMD_SET_DEVICE = 0, 1
DEV_IFNAME, DEV_PRIVATE_KEY, DEV_PUBLIC_KEY, DEV_LISTEN_PORT, DEV_PEERS = 2, 3, 4, 6, 8
PEER_PUBLIC_KEY, PEER_FLAGS, PEER_ENDPOINT, PEER_KEEPALIVE, PEER_HANDSHAKE = 1, 3, 4, 5, 6
PEER_RX, PEER_TX, PEER_ALLOWEDIPS = 7, 8, 9
IP_FAMILY, IP_ADDR, IP_MASK = 1, 2, 3


def attr(ty, data):
    data = bytes(data)
    pad = (4 - len(data) % 4) % 4
    return struct.pack("=HH", 4 + len(data), ty) + data + b"\0" * pad


def nest(ty, *parts):
    body = b"".join(parts)
    return struct.pack("=HH", 4 + len(body), ty | NLA_F_NESTED) + body


def attrs(data):
    off = 0
    while off + 4 <= len(data):
        length, ty = struct.unpack_from("=HH", data, off)
        if length < 4 or off + length > len(data):
            return
        yield ty & 0x3FFF, data[off + 4 : off + length]
        off += (length + 3) & ~3


class Netlink:
    def __init__(self):
        self.sock = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_GENERIC)
        self.sock.bind((0, 0))
        self.seq = 0

    def call(self, ty, flags, cmd, payload):
        self.seq += 1
        body = struct.pack("=BBH", cmd, 1, 0) + payload
        self.sock.send(struct.pack("=IHHII", 16 + len(body), ty, NLM_F_REQUEST | flags, self.seq, 0) + body)
        replies = []
        while True:
            data = self.sock.recv(1 << 16)
            off = 0
            while off + 16 <= len(data):
                length, mtype, _, seq, _ = struct.unpack_from("=IHHII", data, off)
                if mtype in (NLMSG_ERROR, NLMSG_DONE):
                    code = struct.unpack_from("=i", data, off + 16)[0]
                    if code:
                        raise OSError(-code, os.strerror(-code))
                    return replies
                replies.append(data[off + 20 : off + length])
                off += (length + 3) & ~3

    def family(self, name):
        for reply in self.call(GENL_ID_CTRL, NLM_F_ACK, CTRL_CMD_GETFAMILY, attr(CTRL_ATTR_FAMILY_NAME, name.encode() + b"\0")):
            for ty, value in attrs(reply):
                if ty == CTRL_ATTR_FAMILY_ID:
                    return struct.unpack("=H", value[:2])[0]
        raise OSError("no wireguard netlink family")


def endpoint(value):
    family, port = struct.unpack_from("=H", value)[0], struct.unpack_from("!H", value, 2)[0]
    if family == socket.AF_INET:
        return f"{socket.inet_ntop(socket.AF_INET, value[4:8])}:{port}"
    if family == socket.AF_INET6:
        return f"[{socket.inet_ntop(socket.AF_INET6, value[8:24])}]:{port}"
    return None


def device(nl, fam, name, secret=False):
    out = {"peers": {}}
    for reply in nl.call(fam, NLM_F_DUMP, WG_CMD_GET_DEVICE, attr(DEV_IFNAME, name.encode() + b"\0")):
        for ty, value in attrs(reply):
            if ty == DEV_PRIVATE_KEY and secret:
                out["private_key"] = value.hex()
            elif ty == DEV_PUBLIC_KEY:
                out["public_key"] = value.hex()
            elif ty == DEV_LISTEN_PORT:
                out["listen_port"] = struct.unpack("=H", value[:2])[0]
            elif ty == DEV_PEERS:
                for _, peer in attrs(value):
                    add_peer(out["peers"], peer)
    out["peers"] = list(out["peers"].values())
    return out


def add_peer(peers, data):
    peer = {"allowed": []}
    for ty, value in attrs(data):
        if ty == PEER_PUBLIC_KEY:
            peer["public_key"] = value.hex()
        elif ty == PEER_ENDPOINT:
            peer["endpoint"] = endpoint(value)
        elif ty == PEER_KEEPALIVE:
            peer["keepalive"] = struct.unpack("=H", value[:2])[0]
        elif ty == PEER_HANDSHAKE:
            secs, nanos = struct.unpack("=qq", value[:16])
            peer["last_handshake"] = secs + nanos / 1e9
        elif ty in (PEER_RX, PEER_TX):
            peer["rx_bytes" if ty == PEER_RX else "tx_bytes"] = struct.unpack("=Q", value[:8])[0]
        elif ty == PEER_ALLOWEDIPS:
            for _, ip in attrs(value):
                fields = dict(attrs(ip))
                family = struct.unpack("=H", fields[IP_FAMILY][:2])[0]
                addr = socket.inet_ntop(family, fields[IP_ADDR])
                peer["allowed"].append(f"{addr}/{fields[IP_MASK][0]}")
    known = peers.setdefault(peer["public_key"], {"allowed": []})
    allowed = known["allowed"] + peer.pop("allowed")
    known.update(peer)
    known["allowed"] = allowed


def allow(nl, fam, name, key, cidr):
    addr, mask = cidr.split("/")
    ip = nest(0, attr(IP_FAMILY, struct.pack("=H", socket.AF_INET)), attr(IP_ADDR, socket.inet_aton(addr)), attr(IP_MASK, [int(mask)]))
    update_only = attr(PEER_FLAGS, struct.pack("=I", 4))
    peer = nest(0, attr(PEER_PUBLIC_KEY, bytes.fromhex(key)), update_only, nest(PEER_ALLOWEDIPS, ip))
    nl.call(fam, NLM_F_ACK, WG_CMD_SET_DEVICE, attr(DEV_IFNAME, name.encode() + b"\0") + nest(DEV_PEERS, peer))


def scan(pid, key):
    needle, found = bytes.fromhex(key), 0
    with open(f"/proc/{pid}/maps") as maps, open(f"/proc/{pid}/mem", "rb", 0) as mem:
        for line in maps:
            m = re.match(r"([0-9a-f]+)-([0-9a-f]+) (r)", line)
            if not m or "[vvar" in line or "[vsyscall]" in line:
                continue
            start, end = int(m.group(1), 16), int(m.group(2), 16)
            # In chunks that overlap by a key's length, so that none is
            # missed at a boundary or counted twice.
            at = start
            while at < end:
                try:
                    mem.seek(at)
                    chunk = mem.read(min(end - at, 16 << 20) + len(needle) - 1)
                except OSError:
                    break
                found += chunk.count(needle)
                at += 16 << 20
    return found


def files(key, paths):
    raw = bytes.fromhex(key)
    forms = [raw, key.encode(), key.upper().encode(), base64.b64encode(raw)]
    for top in paths:
        for root, _, names in os.walk(top):
            for name in names:
                path = os.path.join(root, name)
                try:
                    with open(path, "rb") as f:
                        data = f.read()
                except OSError:
                    continue
                if any(form in data for form in forms):
                    print(path)


def main():
    command, args = sys.argv[1], sys.argv[2:]
    if command == "scan":
        print(scan(int(args[0]), args[1]))
        return
    if command == "files":
        files(args[0], args[1:])
        return
    nl = Netlink()
    fam = nl.family("wireguard")
    if command == "show":
        print(json.dumps(device(nl, fam, args[0] if args else "arswg0")))
    elif command == "private-key":
        print(device(nl, fam, args[0] if args else "arswg0", secret=True)["private_key"])
    elif command == "allow":
        allow(nl, fam, *args)
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
