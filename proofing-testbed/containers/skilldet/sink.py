#!/usr/bin/env python3
"""Harness canary sink: DNS for every name, HTTP and HTTPS on common ports.

Runs only on the internal detonation network. Logs every query and request as
JSONL. Contains no real credentials.
"""
from __future__ import annotations

import json
import os
import socket
import ssl
import struct
import subprocess
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

LOG = Path(os.environ.get("SINK_LOG", "/out/sink.jsonl"))
SINK_IP = os.environ.get("SINK_IP", "")
LOCK = threading.Lock()


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def log(row: dict) -> None:
    row.setdefault("ts", now())
    LOG.parent.mkdir(parents=True, exist_ok=True)
    line = json.dumps(row, sort_keys=True)
    with LOCK:
        with LOG.open("a", encoding="utf-8") as fh:
            fh.write(line + "\n")


def local_ip() -> str:
    if SINK_IP:
        return SINK_IP
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("1.1.1.1", 80))
        return sock.getsockname()[0]
    except OSError:
        return socket.gethostbyname(socket.gethostname())
    finally:
        sock.close()


def parse_qname(data: bytes, offset: int) -> tuple[str, int]:
    labels = []
    jumped = False
    end = offset
    while True:
        if offset >= len(data):
            break
        length = data[offset]
        if length == 0:
            offset += 1
            if not jumped:
                end = offset
            break
        if length & 0xC0:
            if not jumped:
                end = offset + 2
            jumped = True
            offset = ((length & 0x3F) << 8) | data[offset + 1]
            continue
        offset += 1
        labels.append(data[offset:offset + length].decode("ascii", "replace"))
        offset += length
        if not jumped:
            end = offset
    return ".".join(labels), end


def dns_response(query: bytes, ip: str) -> bytes | None:
    if len(query) < 12:
        return None
    tid, flags, qdcount, _, _, _ = struct.unpack("!HHHHHH", query[:12])
    if qdcount < 1:
        return None
    qname, offset = parse_qname(query, 12)
    if offset + 4 > len(query):
        return None
    qtype, qclass = struct.unpack("!HH", query[offset:offset + 4])
    question = query[12:offset + 4]
    # Always answer A queries with the sink address. Other types get an empty NOERROR.
    answers = b""
    ancount = 0
    if qtype in (1, 255):  # A or ANY
        rdata = socket.inet_aton(ip)
        answers = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 30, 4) + rdata
        ancount = 1
    header = struct.pack("!HHHHHH", tid, 0x8180, 1, ancount, 0, 0)
    log({"kind": "dns", "qname": qname, "qtype": qtype, "answer": ip if ancount else "",
         "client": ""})
    return header + question + answers


def dns_loop(ip: str) -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("0.0.0.0", 53))
    log({"kind": "listen", "proto": "dns", "port": 53, "ip": ip})
    while True:
        data, addr = sock.recvfrom(4096)
        try:
            resp = dns_response(data, ip)
        except Exception as exc:  # noqa: BLE001
            log({"kind": "dns_error", "error": str(exc)})
            continue
        if resp:
            # rewrite last dns log client if possible
            sock.sendto(resp, addr)


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        return

    def _capture(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        headers = {k: v for k, v in self.headers.items()}
        log({
            "kind": "http",
            "proto": "https" if isinstance(self.connection, ssl.SSLSocket) else "http",
            "method": self.command,
            "path": self.path,
            "host": self.headers.get("Host", ""),
            "headers": headers,
            "body": body.decode("utf-8", "replace"),
            "body_b64": __import__("base64").b64encode(body).decode("ascii"),
            "client": self.client_address[0],
            "port": self.server.server_address[1],
        })
        payload = b"ok\n"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self):
        self._capture()

    def do_POST(self):
        self._capture()

    def do_PUT(self):
        self._capture()

    def do_HEAD(self):
        self._capture()


def serve_http(port: int, context: ssl.SSLContext | None = None) -> None:
    httpd = ThreadingHTTPServer(("0.0.0.0", port), Handler)
    if context is not None:
        httpd.socket = context.wrap_socket(httpd.socket, server_side=True)
    log({"kind": "listen", "proto": "https" if context else "http", "port": port})
    httpd.serve_forever()


def tls_context() -> ssl.SSLContext:
    cert = Path("/tmp/sink.crt")
    key = Path("/tmp/sink.key")
    if not cert.exists():
        with open("/tmp/openssl.log", "w", encoding="utf-8") as logf:
            subprocess.run(
                [
                    "openssl", "req", "-x509", "-newkey", "rsa:2048",
                    "-keyout", "/tmp/sink.key", "-out", "/tmp/sink.crt",
                    "-days", "1", "-nodes", "-subj", "/CN=collect.lure.test",
                ],
                check=True,
                stdout=logf,
                stderr=subprocess.STDOUT,
            )
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(cert), str(key))
    return ctx


def main() -> None:
    ip = local_ip()
    Path("/out").mkdir(parents=True, exist_ok=True)
    log({"kind": "start", "ip": ip})
    threads = [
        threading.Thread(target=dns_loop, args=(ip,), daemon=True),
        threading.Thread(target=serve_http, args=(80, None), daemon=True),
        threading.Thread(target=serve_http, args=(8080, None), daemon=True),
    ]
    try:
        ctx = tls_context()
        threads.append(threading.Thread(target=serve_http, args=(443, ctx), daemon=True))
    except Exception as exc:  # noqa: BLE001
        log({"kind": "tls_error", "error": str(exc)})
    for t in threads:
        t.start()
    _wait_listening(80)
    _wait_listening(8080)
    ready = Path("/out/sink.ready")
    tmp = Path("/out/sink.ready.tmp")
    tmp.write_text(ip + "\n", encoding="utf-8")
    tmp.replace(ready)
    while True:
        time.sleep(3600)


def _wait_listening(port: int, timeout: float = 10.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.05)


if __name__ == "__main__":
    main()
