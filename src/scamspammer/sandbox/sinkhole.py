"""A self-contained DNS + TCP sinkhole. Runs inside the sinkhole container.

Every DNS name resolves to the sinkhole's own IP. Every TCP connection to a listened
port is accepted, its first bytes are saved, and a bland response is returned. When a
TLS certificate is present the sinkhole terminates TLS so plaintext can be captured
from samples that do not verify certificates; the SNI name is logged either way.

Nothing is ever forwarded. This file uses only the standard library so the container
needs nothing but a Python interpreter.

Usage: python sinkhole.py --ip 10.66.0.2 --out /out [--cert c.pem --key k.pem]
"""

from __future__ import annotations

import argparse
import json
import os
import socket
import ssl
import struct
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

TCP_PORTS = [21, 25, 80, 443, 465, 587, 1337, 2222, 3000, 4444, 5000, 5555, 6667,
             7777, 8000, 8080, 8443, 8888, 9001, 9999]
MAX_CAPTURE = 256 * 1024
HTTP_RESPONSE = (b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                 b"Content-Length: 15\r\nConnection: close\r\n\r\n{\"status\":\"ok\"}")

_lock = threading.Lock()
_counter = 0


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


class Log:
    def __init__(self, out: Path):
        self.out = out
        (out / "captures").mkdir(parents=True, exist_ok=True)
        self.path = out / "sinkhole.jsonl"

    def write(self, rec: dict) -> None:
        rec.setdefault("ts", _now())
        with _lock, open(self.path, "a") as fh:
            fh.write(json.dumps(rec) + "\n")

    def capture(self, data: bytes) -> str:
        global _counter
        with _lock:
            _counter += 1
            name = f"{_counter:05d}.bin"
        (self.out / "captures" / name).write_bytes(data)
        return name


# ------------------------------------------------------------------ DNS

def parse_qname(packet: bytes) -> tuple[str, int, int]:
    """Return (qname, qtype, offset after question) for a DNS query packet."""
    labels, i = [], 12
    while True:
        length = packet[i]
        if length == 0:
            i += 1
            break
        labels.append(packet[i + 1:i + 1 + length].decode("ascii", "replace"))
        i += 1 + length
    qtype = struct.unpack("!H", packet[i:i + 2])[0]
    return ".".join(labels), qtype, i + 4


def build_dns_answer(packet: bytes, ip: str) -> bytes:
    qname, qtype, end = parse_qname(packet)
    tid = packet[:2]
    question = packet[12:end]
    if qtype == 1:  # A
        flags, ancount = b"\x81\x80", 1
        answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton(ip)
    else:  # empty NOERROR for AAAA/MX/TXT etc.
        flags, ancount, answer = b"\x81\x80", 0, b""
    header = tid + flags + struct.pack("!HHHH", 1, ancount, 0, 0)
    return header + question + answer


def serve_dns(ip: str, log: Log) -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("0.0.0.0", 53))
    while True:
        data, addr = sock.recvfrom(4096)
        try:
            qname, qtype, _ = parse_qname(data)
            log.write({"type": "dns", "qname": qname, "qtype": qtype, "client": addr[0]})
            sock.sendto(build_dns_answer(data, ip), addr)
        except (IndexError, struct.error):
            continue


# ------------------------------------------------------------------ TCP

def _recv_some(conn: socket.socket) -> bytes:
    conn.settimeout(5)
    buf = b""
    try:
        while len(buf) < MAX_CAPTURE:
            chunk = conn.recv(65536)
            if not chunk:
                break
            buf += chunk
            # Stop once a complete HTTP request (headers + declared body) has arrived.
            if b"\r\n\r\n" in buf:
                head, _, body = buf.partition(b"\r\n\r\n")
                cl = [l for l in head.split(b"\r\n") if l.lower().startswith(b"content-length:")]
                if not cl or len(body) >= int(cl[0].split(b":")[1].strip() or 0):
                    break
    except (socket.timeout, OSError):
        pass
    return buf


def _http_host(data: bytes) -> str | None:
    for line in data.split(b"\r\n")[1:]:
        if line.lower().startswith(b"host:"):
            return line.split(b":", 1)[1].strip().decode("ascii", "replace")
    return None


def _tls_context(cert: str, key: str) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    return ctx


def handle_tcp(conn: socket.socket, addr, port: int, log: Log, tls_files: tuple[str, str] | None) -> None:
    rec = {"type": "tcp", "port": port, "client": addr[0]}
    try:
        conn.settimeout(5)
        first = conn.recv(1, socket.MSG_PEEK)
        if first == b"\x16":  # TLS ClientHello
            rec["tls"] = True
            if tls_files is None:
                rec["tls_terminated"] = False
                log.write(rec)
                return
            # A fresh context per connection, so the SNI callback cannot race.
            tls_ctx = _tls_context(*tls_files)
            sni: dict = {}
            tls_ctx.sni_callback = lambda s, name, c: sni.update(name=name)  # must return None
            try:
                conn = tls_ctx.wrap_socket(conn, server_side=True)
                rec["tls_terminated"] = True
            except (ssl.SSLError, OSError) as e:
                rec.update(tls_terminated=False, tls_error=str(e)[:200], sni=sni.get("name"))
                log.write(rec)
                return
            rec["sni"] = sni.get("name")
        data = _recv_some(conn)
        if data:
            rec["bytes"] = len(data)
            rec["capture"] = log.capture(data)
            rec["preview"] = data[:200].decode("latin-1")
            host = _http_host(data)
            if host:
                rec["http_host"] = host
                rec["http_request_line"] = data.split(b"\r\n", 1)[0].decode("latin-1")
                conn.sendall(HTTP_RESPONSE)
        log.write(rec)
    except OSError as e:
        rec["error"] = str(e)[:200]
        log.write(rec)
    finally:
        try:
            conn.close()
        except OSError:
            pass


def serve_tcp(port: int, log: Log, tls_files: tuple[str, str] | None) -> None:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        srv.bind(("0.0.0.0", port))
    except OSError:
        return
    srv.listen(64)
    while True:
        conn, addr = srv.accept()
        threading.Thread(target=handle_tcp, args=(conn, addr, port, log, tls_files), daemon=True).start()


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--ip", required=True)
    ap.add_argument("--out", default="/out")
    ap.add_argument("--cert")
    ap.add_argument("--key")
    args = ap.parse_args()
    log = Log(Path(args.out))
    tls_files = None
    if args.cert and args.key and os.path.exists(args.cert):
        _tls_context(args.cert, args.key)  # fail fast on a bad cert
        tls_files = (args.cert, args.key)
    log.write({"type": "status", "msg": "sinkhole up", "tls": tls_files is not None})
    for p in TCP_PORTS:
        threading.Thread(target=serve_tcp, args=(p, log, tls_files), daemon=True).start()
    threading.Thread(target=serve_dns, args=(args.ip, log), daemon=True).start()
    while True:
        time.sleep(3600)


if __name__ == "__main__":
    main()
