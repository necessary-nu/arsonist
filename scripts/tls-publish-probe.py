#!/usr/bin/env python3
"""TLS servers and clients for the tls publish tests: the netns harness's
stand-in units and the acceptance run's real ones.

  tls-publish-probe.py serve NAME PORT CERT KEY [PORT CERT KEY]...
      TLS servers, each offering ALPN h2, http/1.1 and acme-tls/1. After
      each handshake the server sends one line,
          NAME saw ADDR:PORT sni=SNI alpn=ALPN
      ADDR:PORT being the client's address and port as this server sees
      them, then answers every line it reads with "NAME echo LINE" until
      the client closes. It logs "NAME PORT from ADDR:PORT sni=SNI" for
      each handshake.

  tls-publish-probe.py connect HOST PORT --sni NAME --ca CA [--alpn P]
                       [--sport PORT] [--hold S | --hold-until FILE |
                       --chat-until FILE] [--timeout S]
      A TLS client sending SNI NAME, verifying the server's certificate
      against CA for NAME, or, with --ca none, not at all, from source
      port PORT if given. Prints the
      server's line followed by "cn=" and its certificate's common name;
      with --hold, waits S seconds on the same connection, or with
      --hold-until until FILE exists (at most ten minutes), then sends a
      line and prints its echo after " / ". With --chat-until it sends a
      line every 50 ms and checks each echo until FILE exists, then prints
      " / chatted N lines", or " / chat broke after N lines: WHY". On
      failure it prints CLOSED (the connection ended before the handshake
      did), REFUSED, TIMEOUT, or TLSERROR and the reason.

  tls-publish-probe.py loop HOST PORT --sni NAME --ca CA --until FILE
                       [--workers N] [--timeout S]
      N clients (default 8) each open a connection, check the server's
      line and one echo, and close it, over and over until FILE exists
      (at most ten minutes). Prints "ok=N failed=M", then each kind of
      failure and its count.

  tls-publish-probe.py raw HOST PORT HEX [--timeout S]
      Sends the bytes HEX and prints CLOSED once the peer closes the
      connection without sending anything, RESET, or TIMEOUT.
"""

import argparse
import os
import socket
import ssl
import sys
import threading
import time


def log(line):
    print(line, flush=True)


def handle(name, port, context, raw, addr):
    peer = f"{addr[0]}:{addr[1]}"
    try:
        raw.settimeout(15)
        conn = context.wrap_socket(raw, server_side=True)
        conn.settimeout(None)
    except (OSError, ssl.SSLError) as e:
        log(f"{name} {port} from {peer} handshake failed: {e}")
        raw.close()
        return
    try:
        with conn:
            sni = getattr(conn, "sni", None) or "-"
            alpn = conn.selected_alpn_protocol() or "-"
            log(f"{name} {port} from {peer} sni={sni}")
            conn.sendall(f"{name} saw {peer} sni={sni} alpn={alpn}\n".encode())
            pending = b""
            while True:
                data = conn.recv(4096)
                if not data:
                    return
                pending += data
                while b"\n" in pending:
                    line, pending = pending.split(b"\n", 1)
                    conn.sendall(f"{name} echo {line.decode(errors='replace')}\n".encode())
    except (OSError, ssl.SSLError) as e:
        log(f"{name} {port} from {peer} failed: {e}")


def serve_one(name, port, cert, key):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    context.set_alpn_protocols(["h2", "http/1.1", "acme-tls/1"])

    def remember(conn, server_name, _context):
        conn.sni = server_name

    context.sni_callback = remember
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("0.0.0.0", port))
    sock.listen(64)
    while True:
        raw, addr = sock.accept()
        threading.Thread(target=handle, args=(name, port, context, raw, addr), daemon=True).start()


def serve(name, specs):
    if not specs or len(specs) % 3:
        sys.exit("serve NAME PORT CERT KEY [PORT CERT KEY]...")
    for i in range(0, len(specs), 3):
        port, cert, key = int(specs[i]), specs[i + 1], specs[i + 2]
        threading.Thread(target=serve_one, args=(name, port, cert, key), daemon=True).start()
    log(f"{name} listening")
    while True:
        time.sleep(3600)


def common_name(cert):
    for rdn in cert.get("subject", ()):
        for key, value in rdn:
            if key == "commonName":
                return value
    return "-"


def read_line(conn):
    data = b""
    while not data.endswith(b"\n"):
        chunk = conn.recv(4096)
        if not chunk:
            break
        data += chunk
    return data.decode(errors="replace").strip()


def connect(args):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    if args.ca == "none":
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    else:
        context.load_verify_locations(args.ca)
    if args.alpn:
        context.set_alpn_protocols(args.alpn.split(","))
    source = ("", args.sport) if args.sport else None
    sock = socket.create_connection((args.host, args.port), timeout=args.timeout, source_address=source)
    try:
        conn = context.wrap_socket(sock, server_hostname=args.sni or None)
        line = read_line(conn)
        if not line:
            print("CLOSED")
            return
        cert = conn.getpeercert()
        if not cert:
            der = conn.getpeercert(binary_form=True)
            cn = "unverified" if der else "-"
        else:
            cn = common_name(cert)
        out = f"{line} cn={cn}"
        if args.chat_until:
            out += f" / {chat(conn, args.chat_until, args.timeout)}"
        elif args.hold is not None or args.hold_until:
            deadline = time.monotonic() + (args.hold if args.hold is not None else 600)
            while time.monotonic() < deadline:
                if args.hold_until and os.path.exists(args.hold_until):
                    break
                time.sleep(min(0.2, max(0, deadline - time.monotonic())))
            conn.settimeout(args.timeout)
            conn.sendall(b"after the hold\n")
            out += f" / {read_line(conn)}"
        print(out)
    finally:
        sock.close()


def chat(conn, until, timeout):
    """Sends a numbered line every 50 ms and checks its echo, until the
    file `until` exists."""
    conn.settimeout(timeout)
    deadline = time.monotonic() + 600
    n = 0
    try:
        while not os.path.exists(until) and time.monotonic() < deadline:
            conn.sendall(f"line {n}\n".encode())
            echo = read_line(conn)
            if not echo.endswith(f" echo line {n}"):
                return f"chat broke after {n} lines: got {echo!r}"
            n += 1
            time.sleep(0.05)
    except (OSError, ssl.SSLError) as e:
        return f"chat broke after {n} lines: {e}"
    return f"chatted {n} lines"


def one_connection(args, context):
    """One whole connection: the server's line and one echo."""
    sock = socket.create_connection((args.host, args.port), timeout=args.timeout)
    try:
        conn = context.wrap_socket(sock, server_hostname=args.sni or None)
        if not read_line(conn):
            return "closed before the server's line"
        conn.sendall(b"ping\n")
        if not read_line(conn).endswith(" echo ping"):
            return "no echo"
        return None
    finally:
        sock.close()


def loop(args):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    if args.ca == "none":
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    else:
        context.load_verify_locations(args.ca)
    deadline = time.monotonic() + 600
    counts, lock = {}, threading.Lock()

    def worker():
        while not os.path.exists(args.until) and time.monotonic() < deadline:
            try:
                why = one_connection(args, context)
            except ConnectionRefusedError:
                why = "refused"
            except ConnectionResetError:
                why = "reset"
            except (socket.timeout, TimeoutError):
                why = "timeout"
            except (OSError, ssl.SSLError) as e:
                why = f"{type(e).__name__}: {e}"
            with lock:
                counts[why or "ok"] = counts.get(why or "ok", 0) + 1

    workers = [threading.Thread(target=worker) for _ in range(args.workers)]
    for w in workers:
        w.start()
    for w in workers:
        w.join()
    ok = counts.pop("ok", 0)
    print(f"ok={ok} failed={sum(counts.values())}"
          + "".join(f"; {why}: {n}" for why, n in sorted(counts.items())))


def raw(args):
    sock = socket.create_connection((args.host, args.port), timeout=args.timeout)
    try:
        sock.sendall(bytes.fromhex(args.hex))
        data = sock.recv(4096)
        print("CLOSED" if not data else f"ANSWERED {data[:32].hex()}")
    except ConnectionResetError:
        print("RESET")
    except socket.timeout:
        print("TIMEOUT")
    finally:
        sock.close()


def main():
    if len(sys.argv) > 2 and sys.argv[1] == "serve":
        serve(sys.argv[2], sys.argv[3:])
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command", required=True)
    c = sub.add_parser("connect")
    c.add_argument("host")
    c.add_argument("port", type=int)
    c.add_argument("--sni")
    c.add_argument("--ca", required=True)
    c.add_argument("--alpn")
    c.add_argument("--sport", type=int)
    c.add_argument("--hold", type=float)
    c.add_argument("--hold-until")
    c.add_argument("--chat-until")
    c.add_argument("--timeout", type=float, default=5)
    lp = sub.add_parser("loop")
    lp.add_argument("host")
    lp.add_argument("port", type=int)
    lp.add_argument("--sni")
    lp.add_argument("--ca", required=True)
    lp.add_argument("--until", required=True)
    lp.add_argument("--workers", type=int, default=8)
    lp.add_argument("--timeout", type=float, default=5)
    r = sub.add_parser("raw")
    r.add_argument("host")
    r.add_argument("port", type=int)
    r.add_argument("hex")
    r.add_argument("--timeout", type=float, default=5)
    args = parser.parse_args()
    try:
        {"connect": connect, "loop": loop, "raw": raw}[args.command](args)
    except ConnectionRefusedError:
        print("REFUSED")
    except (socket.timeout, TimeoutError):
        print("TIMEOUT")
    except ssl.SSLCertVerificationError as e:
        print(f"TLSERROR {e.verify_message}")
    except ssl.SSLError as e:
        reason = e.reason or str(e)
        print("CLOSED" if "EOF" in reason or "UNEXPECTED_EOF" in reason else f"TLSERROR {reason}")
    except ConnectionResetError:
        print("CLOSED")
    except OSError as e:
        print(f"ERROR {e}")


if __name__ == "__main__":
    main()
