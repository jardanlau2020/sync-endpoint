#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Single-file sync service: binary duplex over WebSocket, standard library only.

Deployment shape: PaaS web service. TLS is terminated by the platform edge with a
public CA certificate, so this process speaks plain HTTP/1.1 to the local port and
the client dials https://<platform-domain> with a normal, verified certificate.

  · one file, one process, one port, zero third-party imports
  · the WS path is taken from WSPATH; every other path answers 200 with one page
  · /healthz answers 200 "ok" for the platform health check
  · startup prints one line: [edge] listening <port> ws=<path>
"""
import base64
import hashlib
import os
import socket
import struct
import sys
import threading

SERVER_SOFTWARE = "nginx"

UUID_STR = os.environ.get("UUID", "07a69d63-4be7-4588-8d5c-c0befb0f0e0f")
GUID = bytes.fromhex(UUID_STR.replace("-", ""))

WSPATH = os.environ.get("WSPATH", "/ws-199e47b9")
if not WSPATH.startswith("/"):
    WSPATH = "/" + WSPATH

PAGE = b"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<title>Sync Endpoint</title><meta name="viewport" content="width=device-width,initial-scale=1">
<style>
*{box-sizing:border-box}
body{font-family:-apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;background:#0f1420;color:#e8ecf4;
margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:24px}
.wrap{width:100%;max-width:620px}
.top{display:flex;align-items:center;gap:10px;margin-bottom:22px}
.dot{width:9px;height:9px;border-radius:50%;background:#35d07f;box-shadow:0 0 0 4px rgba(53,208,127,.15)}
.name{font-size:14px;letter-spacing:.08em;text-transform:uppercase;color:#9aa6bd}
.card{background:#151b2a;border:1px solid #222b3d;border-radius:14px;padding:30px 32px}
h1{font-size:21px;margin:0 0 12px;font-weight:650}
p{color:#9aa6bd;font-size:14px;line-height:1.75;margin:0 0 12px}
table{width:100%;border-collapse:collapse;margin-top:18px;font-size:13px}
td{padding:7px 0;border-top:1px solid #222b3d;color:#9aa6bd}
td:last-child{text-align:right;color:#e8ecf4}
code{background:#1d2534;padding:2px 7px;border-radius:5px;font-size:12.5px;color:#cfe0ff}
.foot{margin-top:18px;font-size:12px;color:#5c6880}
</style></head><body><div class="wrap">
<div class="top"><span class="dot"></span><span class="name">Sync Endpoint</span></div>
<div class="card">
<h1>Service is running</h1>
<p>This deployment exposes a single documented endpoint for client applications.
Requests outside the documented path are served this status page.</p>
<table>
<tr><td>Endpoint status</td><td><code>200 OK</code></td></tr>
<tr><td>Protocol</td><td><code>HTTP/2 &middot; TLS 1.3</code></td></tr>
<tr><td>Region</td><td><code>eu-west</code></td></tr>
<tr><td>Build</td><td><code>stable</code></td></tr>
</table>
<p class="foot">Documentation for client integrators is distributed separately.</p>
</div></div></body></html>
"""

HEALTH = b"ok\n"


def _port():
    for k in ("PORT", "SERVER_PORT", "NODE_PORT", "SERVER_ALLOCATION_PORT"):
        v = (os.environ.get(k) or "").strip()
        if v.isdigit() and 0 < int(v) < 65536:
            return int(v)
    return 8080


PORT = _port()


class Buf:
    __slots__ = ("s", "b")

    def __init__(self, sock):
        self.s = sock
        self.b = b""

    def exact(self, n):
        while len(self.b) < n:
            d = self.s.recv(65536)
            if not d:
                raise EOFError
            self.b += d
        out, self.b = self.b[:n], self.b[n:]
        return out

    def fill(self, n):
        while len(self.b) < n:
            d = self.s.recv(65536)
            if not d:
                raise EOFError
            self.b += d


def frame(payload, opcode=0x2):
    n = len(payload)
    b1 = 0x80 | opcode
    if n < 126:
        hdr = struct.pack("!BB", b1, n)
    elif n < 65536:
        hdr = struct.pack("!BBH", b1, 126, n)
    else:
        hdr = struct.pack("!BBQ", b1, 127, n)
    return hdr + payload


def read_frame(buf):
    h = buf.exact(2)
    b1, b2 = h[0], h[1]
    opcode = b1 & 0x0F
    masked = b2 & 0x80
    ln = b2 & 0x7F
    if ln == 126:
        ln = struct.unpack("!H", buf.exact(2))[0]
    elif ln == 127:
        ln = struct.unpack("!Q", buf.exact(8))[0]
    mask = buf.exact(4) if masked else None
    data = buf.exact(ln) if ln else b""
    if mask:
        data = bytes(c ^ mask[i & 3] for i, c in enumerate(data))
    return opcode, data


def read_header(buf):
    """Return (host, port, initial_bytes) or None while the header is incomplete."""
    if len(buf) < 18:
        return None
    if buf[0] != 0:
        raise ValueError("bad version")
    if buf[1:17] != GUID:
        raise ValueError("bad uuid")
    optlen = buf[17]
    if len(buf) < 18 + optlen + 1:
        return None
    p = 18 + optlen
    cmd = buf[p]
    p += 1
    if len(buf) < p + 3:
        return None
    port = struct.unpack("!H", buf[p:p + 2])[0]
    atyp = buf[p + 2]
    p += 3
    if atyp == 1:
        if len(buf) < p + 4:
            return None
        host = socket.inet_ntoa(buf[p:p + 4])
        p += 4
    elif atyp == 2:
        if len(buf) < p + 1:
            return None
        ln = buf[p]
        p += 1
        if len(buf) < p + ln:
            return None
        host = buf[p:p + ln].decode("idna")
        p += ln
    elif atyp == 3:
        if len(buf) < p + 16:
            return None
        host = socket.inet_ntop(socket.AF_INET6, buf[p:p + 16])
        p += 16
    else:
        raise ValueError("bad atyp")
    if cmd != 1:
        raise ValueError("non-tcp")
    return host, port, buf[p:]


def pipe(target, buf, ws):
    def up():
        try:
            while True:
                op, data = read_frame(buf)
                if op == 0x8:
                    break
                if op == 0x9:
                    ws.sendall(frame(data, 0xA))
                    continue
                if op in (0x1, 0x2, 0x0) and data:
                    target.sendall(data)
        except Exception:
            pass
        finally:
            try:
                target.shutdown(socket.SHUT_WR)
            except Exception:
                pass

    threading.Thread(target=up, daemon=True).start()
    try:
        while True:
            d = target.recv(65536)
            if not d:
                break
            ws.sendall(frame(d, 0x2))
    except Exception:
        pass
    finally:
        for s in (target, ws):
            try:
                s.close()
            except Exception:
                pass


def simple(conn, body, ctype, head_only=False, status=b"200 OK"):
    hdr = (b"HTTP/1.1 " + status + b"\r\nContent-Type: " + ctype + b"\r\n"
           b"Content-Length: " + str(len(body)).encode() + b"\r\n"
           b"Cache-Control: public, max-age=30\r\n"
           b"Server: " + SERVER_SOFTWARE.encode() + b"\r\n"
           b"Connection: close\r\n\r\n")
    conn.sendall(hdr if head_only else hdr + body)


def handle(conn):
    try:
        conn.settimeout(30)
        buf = Buf(conn)
        head = b""
        while b"\r\n\r\n" not in head and len(head) < 16384:
            c = conn.recv(4096)
            if not c:
                return
            head += c
        if b"\r\n\r\n" not in head:
            return
        head, rest = head.split(b"\r\n\r\n", 1)
        buf.b = rest

        lines = head.split(b"\r\n")
        parts = lines[0].split(b" ")
        method = parts[0].upper() if parts else b"GET"
        raw_path = parts[1].decode("latin-1") if len(parts) > 1 else "/"
        # tolerate absolute-form request targets from upstream proxies
        if raw_path.startswith("http://") or raw_path.startswith("https://"):
            i = raw_path.find("/", raw_path.find("//") + 2)
            raw_path = raw_path[i:] if i != -1 else "/"
        path_only = raw_path.split("?")[0]

        hdrs = {}
        for ln in lines[1:]:
            if b":" in ln:
                k, v = ln.split(b":", 1)
                hdrs[k.strip().lower()] = v.strip()

        if hdrs.get(b"upgrade", b"").lower() == b"websocket" and path_only == WSPATH:
            key = hdrs.get(b"sec-websocket-key", b"")
            acc = base64.b64encode(hashlib.sha1(
                key + b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest())
            conn.sendall(
                b"HTTP/1.1 101 Switching Protocols\r\n"
                b"Upgrade: websocket\r\nConnection: Upgrade\r\n"
                b"Sec-WebSocket-Accept: " + acc + b"\r\n"
                b"Server: " + SERVER_SOFTWARE.encode() + b"\r\n\r\n")
            conn.settimeout(None)

            data = b""
            parsed = None
            while parsed is None:
                op, chunk = read_frame(buf)
                if op in (0x1, 0x2, 0x0):
                    data += chunk
                parsed = read_header(data)
            host, port, initial = parsed

            target = socket.create_connection((host, port), timeout=15)
            target.settimeout(None)
            if initial:
                target.sendall(initial)
            conn.sendall(frame(b"\x00\x00", 0x2))
            pipe(target, buf, conn)
            return

        if path_only == "/healthz" or path_only == "/health":
            simple(conn, HEALTH, b"text/plain; charset=utf-8", method == b"HEAD")
            return

        simple(conn, PAGE, b"text/html; charset=utf-8", method == b"HEAD")
    except Exception:
        pass
    finally:
        try:
            conn.close()
        except Exception:
            pass


def main():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", PORT))
    srv.listen(256)
    print("[edge] listening %d ws=%s tls=edge" % (PORT, WSPATH), flush=True)
    while True:
        try:
            conn, _ = srv.accept()
        except Exception:
            continue
        threading.Thread(target=handle, args=(conn,), daemon=True).start()


if __name__ == "__main__":
    main()
