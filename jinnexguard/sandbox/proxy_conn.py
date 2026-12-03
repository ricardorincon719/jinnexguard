"""Proxy de la fase de descarga. Corre en el HOST, un proceso por conexión.

QEMU lo lanza con `guestfwd=tcp:10.0.2.100:3128-cmd:python3 -I proxy_conn.py
<log> <cerrado>`: la conexión de la VM llega como un socket en los fd 0, 1 y 2
(stderr TAMBIÉN va a la VM, así que aquí nunca se escribe en stderr).

Solo acepta `CONNECT <registro>:443` hacia los registros de ALLOWED. Todo
intento se registra en <log> (JSON por línea). Si existe el archivo <cerrado>,
el proxy ya no deja pasar nada: la fase de descarga terminó.

Solo stdlib y sin importar nada del paquete: corre con `python3 -I`.
"""

from __future__ import annotations

import json
import os
import select
import socket
import sys
import time

ALLOWED = {"pypi.org", "files.pythonhosted.org", "registry.npmjs.org"}
MAX_HEAD = 8192
IDLE_TIMEOUT = 120


def log(path: str, event: dict) -> None:
    event["ts"] = round(time.time(), 3)
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(event, ensure_ascii=False) + "\n")


def read_head(sock: socket.socket) -> bytes:
    buf = b""
    sock.settimeout(15)
    while b"\r\n\r\n" not in buf and len(buf) < MAX_HEAD:
        chunk = sock.recv(4096)
        if not chunk:
            break
        buf += chunk
    return buf


def relay(a: socket.socket, b: socket.socket) -> tuple[int, int]:
    up = down = 0
    a.settimeout(None)
    b.settimeout(None)
    while True:
        ready, _, _ = select.select([a, b], [], [], IDLE_TIMEOUT)
        if not ready:
            return up, down
        for s in ready:
            data = s.recv(65536)
            if not data:
                return up, down
            (b if s is a else a).sendall(data)
            if s is a:
                up += len(data)
            else:
                down += len(data)


def main() -> None:
    log_path, closed_flag = sys.argv[1], sys.argv[2]
    sys.stderr = open(os.devnull, "w")
    guest = socket.socket(fileno=0)
    head = read_head(guest)
    line = head.split(b"\r\n", 1)[0].decode("latin-1", "replace")[:300]
    parts = line.split()
    host = port = None
    if len(parts) == 3 and parts[0] == "CONNECT" and ":" in parts[1]:
        host, _, p = parts[1].rpartition(":")
        port = int(p) if p.isdigit() else None
    event = {"request": line, "host": host, "port": port}

    reason = None
    if os.path.exists(closed_flag):
        reason = "closed"
    elif host is None:
        reason = "not_connect"
    elif host.lower() not in ALLOWED or port != 443:
        reason = "not_allowed"
    if reason:
        event.update(allowed=False, reason=reason)
        log(log_path, event)
        guest.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
        return

    try:
        upstream = socket.create_connection((host, 443), timeout=15)
    except OSError as e:
        event.update(allowed=True, error=str(e))
        log(log_path, event)
        guest.sendall(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
        return
    guest.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
    up, down = relay(guest, upstream)
    event.update(allowed=True, bytes_up=up, bytes_down=down)
    log(log_path, event)


if __name__ == "__main__":
    main()
