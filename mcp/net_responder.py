"""Lightweight isolated-subnet DNS and HTTP diagnostic responder for Host-Only VMnet."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import signal
import socket
import struct
import sys
import threading


def _load_config() -> dict:
    cfg_env = os.environ.get("VM_LAB_CONFIG")
    candidates = [Path(cfg_env)] if cfg_env else []
    here = Path(__file__).resolve().parent
    candidates.extend([here / "lab_config.json", here / "lab_config.example.json"])
    for p in candidates:
        if p.exists():
            try:
                return json.loads(p.read_text(encoding="utf-8"))
            except Exception:
                pass
    return {}


_CFG = _load_config()
_WS = Path(os.environ.get("VM_LAB_WORKSPACE", _CFG.get("workspace_dir", str(Path.cwd()))))

BIND_IP = os.environ.get("VM_LAB_HOST_BIND_IP", _CFG.get("host_bind_ip", "192.168.6.1"))
DNS_PORT = int(os.environ.get("VM_LAB_DNS_PORT", "53"))
HTTP_PORT = int(os.environ.get("VM_LAB_HTTP_PORT", "80"))
LOG_PATH = Path(os.environ.get("VM_LAB_RESPONDER_LOG", str(_WS / "captures" / "net_responder.jsonl")))
PID_PATH = Path(os.environ.get("VM_LAB_RESPONDER_PID", str(_WS / "captures" / "net_responder.pid")))

_LOG_LOCK = threading.Lock()
_STOP_EVENT = threading.Event()


def _log_event(record: dict) -> None:
    """Append a structured JSON line to the responder log file."""
    record["ts"] = datetime.now(timezone.utc).isoformat()
    LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
    line = json.dumps(record, ensure_ascii=False)
    with _LOG_LOCK:
        with LOG_PATH.open("a", encoding="utf-8") as f:
            f.write(line + "\n")


def _parse_dns_question(data: bytes) -> tuple[str, int, int, int]:
    """Parse QNAME, QTYPE, QCLASS, and end offset from a raw DNS query."""
    idx = 12
    labels: list[str] = []
    length = len(data)
    while idx < length:
        label_len = data[idx]
        if label_len == 0:
            idx += 1
            break
        if (label_len & 0xC0) == 0xC0:
            idx += 2
            break
        idx += 1
        labels.append(data[idx : idx + label_len].decode("utf-8", errors="replace"))
        idx += label_len
    if idx + 4 <= length:
        qtype, qclass = struct.unpack("!HH", data[idx : idx + 4])
        end_idx = idx + 4
    else:
        qtype, qclass, end_idx = 1, 1, length
    return ".".join(labels), qtype, qclass, end_idx


def _build_dns_response(query: bytes, qtype: int, end_idx: int) -> bytes:
    """Build a minimal DNS response: A -> BIND_IP, others -> NOERROR empty."""
    txid = query[:2]
    flags = b"\x81\x80"
    qdcount = query[4:6]
    question = query[12:end_idx]
    if qtype == 1:  # A
        header = txid + flags + qdcount + struct.pack("!HHH", 1, 0, 0)
        answer = (
            b"\xc0\x0c"
            + struct.pack("!HHIH", 1, 1, 60, 4)
            + socket.inet_aton(BIND_IP)
        )
        return header + question + answer
    header = txid + flags + qdcount + struct.pack("!HHH", 0, 0, 0)
    return header + question


def _dns_loop() -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((BIND_IP, DNS_PORT))
    sock.settimeout(0.5)
    _log_event({"proto": "dns", "event": "listen", "bind": f"{BIND_IP}:{DNS_PORT}"})
    try:
        while not _STOP_EVENT.is_set():
            try:
                data, addr = sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            if len(data) < 12:
                continue
            qname, qtype, qclass, end_idx = _parse_dns_question(data)
            _log_event(
                {
                    "proto": "dns",
                    "src": f"{addr[0]}:{addr[1]}",
                    "qname": qname,
                    "qtype": qtype,
                    "qclass": qclass,
                    "reply": BIND_IP if qtype == 1 else "NOERROR_EMPTY",
                }
            )
            try:
                resp = _build_dns_response(data, qtype, end_idx)
                sock.sendto(resp, addr)
            except OSError:
                pass
    finally:
        sock.close()


class _LabHTTPHandler(BaseHTTPRequestHandler):
    server_version = "Microsoft-IIS/10.0"
    sys_version = ""

    def log_message(self, format: str, *args) -> None:
        return

    def _handle_any(self, method: str) -> None:
        length = int(self.headers.get("Content-Length", "0") or "0")
        body = self.rfile.read(min(length, 262144)) if length > 0 else b""
        path = self.path
        host = self.headers.get("Host", "")
        _log_event(
            {
                "proto": "http",
                "method": method,
                "src": f"{self.client_address[0]}:{self.client_address[1]}",
                "host": host,
                "path": path,
                "headers": dict(self.headers.items()),
                "body_len": len(body),
                "body_preview": body[:1024].decode("utf-8", errors="replace"),
            }
        )
        if path.startswith("/connecttest.txt"):
            payload = b"Microsoft Connect Test"
            ctype = "text/plain"
        elif path.startswith("/ncsi.txt"):
            payload = b"Microsoft NCSI"
            ctype = "text/plain"
        else:
            payload = b'{"code":0,"status":"ok","msg":"lab_responder"}'
            ctype = "application/json; charset=utf-8"

        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Connection", "close")
        self.end_headers()
        if method != "HEAD":
            self.wfile.write(payload)

    def do_GET(self) -> None:
        self._handle_any("GET")

    def do_POST(self) -> None:
        self._handle_any("POST")

    def do_PUT(self) -> None:
        self._handle_any("PUT")

    def do_HEAD(self) -> None:
        self._handle_any("HEAD")


def _http_loop() -> None:
    httpd = ThreadingHTTPServer((BIND_IP, HTTP_PORT), _LabHTTPHandler)
    httpd.timeout = 0.5
    _log_event({"proto": "http", "event": "listen", "bind": f"{BIND_IP}:{HTTP_PORT}"})
    try:
        while not _STOP_EVENT.is_set():
            httpd.handle_request()
    finally:
        httpd.server_close()


def _handle_stop(signum: int, frame) -> None:
    _STOP_EVENT.set()


def main() -> int:
    global BIND_IP, DNS_PORT, HTTP_PORT, LOG_PATH, PID_PATH
    ap = argparse.ArgumentParser(description="Isolated Host-Only DNS/HTTP diagnostic responder.")
    ap.add_argument("--bind", default=BIND_IP, help="Host-Only bind IP (default: %(default)s)")
    ap.add_argument("--dns-port", type=int, default=DNS_PORT, help="UDP DNS port (default: %(default)s)")
    ap.add_argument("--http-port", type=int, default=HTTP_PORT, help="TCP HTTP port (default: %(default)s)")
    ap.add_argument("--log", default=str(LOG_PATH), help="JSONL log output path")
    ap.add_argument("--pid", default=str(PID_PATH), help="PID file path")
    args = ap.parse_args()

    BIND_IP = args.bind
    DNS_PORT = args.dns_port
    HTTP_PORT = args.http_port
    LOG_PATH = Path(args.log)
    PID_PATH = Path(args.pid)

    PID_PATH.parent.mkdir(parents=True, exist_ok=True)
    PID_PATH.write_text(str(os.getpid()), encoding="utf-8")
    signal.signal(signal.SIGTERM, _handle_stop)
    signal.signal(signal.SIGINT, _handle_stop)

    _log_event({"proto": "sys", "event": "start", "pid": os.getpid(), "bind": BIND_IP})
    t_dns = threading.Thread(target=_dns_loop, daemon=True)
    t_http = threading.Thread(target=_http_loop, daemon=True)
    t_dns.start()
    t_http.start()

    try:
        while not _STOP_EVENT.is_set():
            _STOP_EVENT.wait(0.5)
    finally:
        _log_event({"proto": "sys", "event": "stop", "pid": os.getpid()})
        try:
            if PID_PATH.exists():
                PID_PATH.unlink()
        except OSError:
            pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
