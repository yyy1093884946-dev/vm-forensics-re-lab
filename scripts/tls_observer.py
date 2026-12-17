"""Local TLS observation proxy for an isolated analysis lab.

Listens on configured ports (default 443, 8443), presents a lab-issued leaf
certificate, records plaintext HTTP requests (headers + body), and replies with
a configurable JSON body from --resp.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import socket
import ssl
import threading
import time

_LOCK = threading.Lock()
_REQ_COUNTER = [0]


def log(log_path: str, msg: str) -> None:
    with _LOCK:
        line = "%s %s" % (time.strftime("%H:%M:%S"), msg)
        print(line, flush=True)
        os.makedirs(os.path.dirname(os.path.abspath(log_path)), exist_ok=True)
        with open(log_path, "a", encoding="utf-8") as f:
            f.write(line + "\n")


def default_response(resp_path: str) -> bytes:
    if resp_path and os.path.exists(resp_path):
        try:
            with open(resp_path, "rb") as f:
                return f.read()
        except Exception:
            pass
    return json.dumps(
        {
            "code": 0,
            "success": True,
            "status": "ok",
            "msg": "ok",
            "data": {"token": "LABTOKEN", "expire": "2099-12-31 23:59:59", "days": 9999},
        },
        ensure_ascii=False,
    ).encode("utf-8")


def read_http(conn: socket.socket) -> bytes:
    conn.settimeout(20.0)
    buf = b""
    while b"\r\n\r\n" not in buf:
        try:
            d = conn.recv(65536)
        except socket.timeout:
            break
        if not d:
            return buf
        buf += d
        if len(buf) > 262144:
            break
    head, _, rest = buf.partition(b"\r\n\r\n")
    m = re.search(rb"content-length:\s*(\d+)", head, re.I)
    need = int(m.group(1)) if m else 0
    while len(rest) < need:
        try:
            d = conn.recv(65536)
        except socket.timeout:
            break
        if not d:
            break
        rest += d
    return head + b"\r\n\r\n" + rest


def handle(conn: socket.socket, addr: tuple[str, int], port: int, args: argparse.Namespace) -> None:
    with _LOCK:
        _REQ_COUNTER[0] += 1
        n = _REQ_COUNTER[0]
    try:
        if port != 80:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(args.cert, args.key)
            ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
            try:
                conn = ctx.wrap_socket(conn, server_side=True)
            except Exception as e:
                log(args.log, "TLS FAIL :%d %r" % (port, e))
                return
            log(
                args.log,
                "TLS OK  :%d %s ver=%s cipher=%s"
                % (port, addr[0], conn.version(), conn.cipher()[0] if conn.cipher() else "?"),
            )
        req = read_http(conn)
        if not req:
            log(args.log, "EMPTY REQ :%d from %s" % (port, addr[0]))
            return
        os.makedirs(args.raw_dir, exist_ok=True)
        path = os.path.join(args.raw_dir, "req_%03d_%d.bin" % (n, port))
        with open(path, "wb") as f:
            f.write(req)
        head = req.split(b"\r\n\r\n")[0].decode("latin1", "replace")
        first = head.split("\r\n")[0]
        log(args.log, "REQ #%d :%d  %s" % (n, port, first))
        for line in head.split("\r\n")[1:]:
            if line:
                log(args.log, "    hdr %s" % line)
        body = req.split(b"\r\n\r\n", 1)[1] if b"\r\n\r\n" in req else b""
        if body:
            log(args.log, "    BODY(%d) %s" % (len(body), body[:2000].decode("utf-8", "replace")))
        rb = default_response(args.resp)
        resp = (
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=utf-8\r\n"
            b"Content-Length: " + str(len(rb)).encode() + b"\r\n"
            b"Connection: close\r\n\r\n" + rb
        )
        conn.sendall(resp)
        log(args.log, "RESP #%d %d bytes" % (n, len(rb)))
    except Exception as e:
        log(args.log, "ERR %r" % (e,))
    finally:
        try:
            conn.close()
        except Exception:
            pass


def serve(port: int, args: argparse.Namespace) -> None:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
    except Exception:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        s.bind((args.bind, port))
    except Exception as e:
        log(args.log, "BIND %d FAILED %r" % (port, e))
        return
    s.listen(128)
    log(args.log, "LISTEN %s:%d%s" % (args.bind, port, " (TLS)" if port != 80 else " (plain)"))
    while True:
        try:
            c, a = s.accept()
        except Exception as e:
            log(args.log, "ACCEPT %d err %r" % (port, e))
            continue
        threading.Thread(target=handle, args=(c, a, port, args), daemon=True).start()


def main() -> None:
    ap = argparse.ArgumentParser(description="Isolated lab TLS/HTTP observation proxy.")
    ap.add_argument("--cert", default="./certs/chain.pem", help="Server certificate chain PEM")
    ap.add_argument("--key", default="./certs/leaf.key", help="Server leaf private key PEM")
    ap.add_argument("--log", default="./output/tls_observer.log", help="Text log output path")
    ap.add_argument("--raw-dir", default="./output/tls_observer_raw", help="Directory for raw captured requests")
    ap.add_argument("--resp", default="./output/tls_observer_response.json", help="Custom JSON response file")
    ap.add_argument("--bind", default="0.0.0.0", help="Listen IP (default: 0.0.0.0)")
    ap.add_argument("--ports", default="443,8443", help="Comma-separated TCP ports (default: 443,8443)")
    args = ap.parse_args()

    os.makedirs(args.raw_dir, exist_ok=True)
    log(args.log, "=== TLS observer starting ===")
    ports = [int(p.strip()) for p in args.ports.split(",") if p.strip()]
    for p in ports:
        threading.Thread(target=serve, args=(p, args), daemon=True).start()
    while True:
        time.sleep(3600)


if __name__ == "__main__":
    main()
