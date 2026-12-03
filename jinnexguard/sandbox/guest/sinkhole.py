#!/usr/bin/python3
"""Sumidero de red de la VM del sandbox. Corre como root DENTRO de la VM.

nftables redirige todo el TCP del usuario `runner` a TCP_PORT y su DNS a
DNS_PORT, que además es el único servidor de /etc/resolv.conf (sin resolved). Aquí se acepta todo, se contesta lo mínimo para que el código siga
hablando y se registra cada intento en EVENTS (JSON por línea, solo root):

- DNS: cualquier nombre resuelve a una IP falsa de 198.18.0.0/15, fija por
  nombre, para poder traducir después la IP de una conexión al nombre pedido.
- TCP: destino original (SO_ORIGINAL_DST), proceso que conecta (si se
  encuentra), SNI si es TLS, petición y cuerpo si es HTTP (se responde
  200 vacío), y si no, los primeros bytes en hex.

Solo stdlib: la imagen no debe depender de nada que el repo analizado pueda
tocar.
"""

from __future__ import annotations

import ipaddress
import json
import os
import socket
import struct
import threading
import time

TCP_PORT = 9999
DNS_PORT = 53
EVENTS = "/var/log/jinnexguard/events.jsonl"
FAKE_NET = ipaddress.ip_network("198.18.0.0/15")
MAX_CAPTURE = 64 * 1024        # bytes guardados por conexión
READ_TIMEOUT = 4.0
SO_ORIGINAL_DST = 80

_lock = threading.Lock()
_names: dict[str, str] = {}    # nombre -> IP falsa
_ips: dict[str, str] = {}      # IP falsa -> nombre


def log(event: dict) -> None:
    event["ts"] = round(time.time(), 3)
    line = json.dumps(event, ensure_ascii=False)
    with _lock, open(EVENTS, "a", encoding="utf-8") as f:
        f.write(line + "\n")


def fake_ip(name: str) -> str:
    with _lock:
        ip = _names.get(name)
        if ip is None:
            ip = str(FAKE_NET[len(_names) + 1])
            _names[name] = ip
            _ips[ip] = name
        return ip


# ---------------------------------------------------------------- DNS

def parse_qname(data: bytes, off: int) -> tuple[str, int]:
    labels = []
    while True:
        n = data[off]
        if n == 0:
            return ".".join(labels), off + 1
        if n & 0xC0:                       # compresión: no debería venir en una pregunta
            raise ValueError("compressed qname")
        labels.append(data[off + 1:off + 1 + n].decode("ascii", "replace"))
        off += 1 + n


def dns_answer(query: bytes) -> tuple[bytes, str, int]:
    tid, _flags, qd = struct.unpack("!HHH", query[:6])
    if qd < 1:
        raise ValueError("no question")
    name, off = parse_qname(query, 12)
    qtype, qclass = struct.unpack("!HH", query[off:off + 4])
    question = query[12:off + 4]
    answers = b""
    ancount = 0
    if qtype == 1 and name:                # A
        ip = socket.inet_aton(fake_ip(name.lower()))
        answers = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + ip
        ancount = 1
    # AAAA y el resto: respuesta vacía (NOERROR) para que caigan a A.
    header = struct.pack("!HHHHHH", tid, 0x8180, 1, ancount, 0, 0)
    return header + question + answers, name, qtype


def dns_loop() -> None:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", DNS_PORT))
    while True:
        data, peer = s.recvfrom(4096)
        proc = who(peer[1], udp=True)
        try:
            reply, name, qtype = dns_answer(data)
        except Exception as e:             # paquete raro: se registra y se sigue
            log({"kind": "dns_malformed", "error": str(e), "hex": data[:256].hex()})
            continue
        s.sendto(reply, peer)
        log({"kind": "dns", "name": name, "qtype": qtype,
             "answer": _names.get(name.lower()) if qtype == 1 else None,
             "process": proc})


# ---------------------------------------------------------------- TCP

def original_dst(conn: socket.socket) -> tuple[str, int]:
    raw = conn.getsockopt(socket.SOL_IP, SO_ORIGINAL_DST, 16)
    port, = struct.unpack("!H", raw[2:4])
    return socket.inet_ntoa(raw[4:8]), port


def who(local_port: int, udp: bool = False) -> dict | None:
    """Proceso dueño del socket cliente con ese puerto local (mejor esfuerzo)."""
    table = "/proc/net/udp" if udp else "/proc/net/tcp"
    inode = None
    try:
        with open(table) as f:
            next(f)
            for row in f:
                cols = row.split()
                if int(cols[1].split(":")[1], 16) == local_port:
                    inode = cols[9]
                    break
    except OSError:
        return None
    if not inode or inode == "0":
        return None
    target = f"socket:[{inode}]"
    for pid in filter(str.isdigit, os.listdir("/proc")):
        try:
            for fd in os.listdir(f"/proc/{pid}/fd"):
                if os.readlink(f"/proc/{pid}/fd/{fd}") == target:
                    with open(f"/proc/{pid}/cmdline", "rb") as c:
                        cmd = c.read().replace(b"\0", b" ").decode("utf-8", "replace").strip()
                    return {"pid": int(pid), "uid": os.stat(f"/proc/{pid}").st_uid,
                            "cmdline": cmd[:500]}
        except OSError:
            continue
    return None


def tls_sni(data: bytes) -> str | None:
    """SNI de un ClientHello, o None. Tolerante: cualquier rareza devuelve None."""
    try:
        if data[0] != 0x16 or data[5] != 0x01:
            return None
        p = 9 + 2 + 32                      # cabeceras + versión + random
        p += 1 + data[p]                    # session id
        p += 2 + struct.unpack("!H", data[p:p + 2])[0]   # cipher suites
        p += 1 + data[p]                    # compresión
        end = p + 2 + struct.unpack("!H", data[p:p + 2])[0]
        p += 2
        while p + 4 <= end:
            etype, elen = struct.unpack("!HH", data[p:p + 4])
            if etype == 0:                  # server_name
                nlen = struct.unpack("!H", data[p + 7:p + 9])[0]
                return data[p + 9:p + 9 + nlen].decode("ascii", "replace")
            p += 4 + elen
    except (IndexError, struct.error):
        return None
    return None


def read_some(conn: socket.socket, limit: int) -> bytes:
    buf = b""
    conn.settimeout(READ_TIMEOUT)
    try:
        while len(buf) < limit:
            chunk = conn.recv(min(65536, limit - len(buf)))
            if not chunk:
                break
            buf += chunk
            if buf.startswith((b"GET ", b"HEAD ", b"DELETE ", b"OPTIONS ")) and b"\r\n\r\n" in buf:
                break
            if b"\r\n\r\n" in buf and _http_body_complete(buf):
                break
            if buf[:1] == b"\x16" and len(buf) >= 5 + struct.unpack("!H", buf[3:5])[0]:
                break                       # ClientHello completo
    except (socket.timeout, OSError):
        pass
    return buf


def _http_body_complete(buf: bytes) -> bool:
    head, _, body = buf.partition(b"\r\n\r\n")
    for line in head.split(b"\r\n")[1:]:
        k, _, v = line.partition(b":")
        if k.strip().lower() == b"content-length":
            try:
                return len(body) >= int(v.strip())
            except ValueError:
                return True
    return True


def handle(conn: socket.socket, peer: tuple[str, int]) -> None:
    with conn:
        proc = who(peer[1])                 # primero: el proceso puede salir enseguida
        try:
            ip, port = original_dst(conn)
        except OSError:
            ip, port = "?", 0
        data = read_some(conn, MAX_CAPTURE)
        event = {"kind": "tcp", "dst_ip": ip, "dst_port": port,
                 "dst_name": _ips.get(ip), "process": proc, "bytes": len(data)}
        sni = tls_sni(data)
        if sni is not None or data[:1] == b"\x16":
            event.update(proto="tls", sni=sni)
        elif data[:16].split(b" ")[0] in (b"GET", b"POST", b"PUT", b"PATCH", b"HEAD",
                                          b"DELETE", b"OPTIONS", b"CONNECT"):
            head, _, body = data.partition(b"\r\n\r\n")
            lines = head.decode("latin-1").split("\r\n")
            event.update(proto="http", request=lines[0], headers=lines[1:60],
                         body=body.decode("utf-8", "replace")[:MAX_CAPTURE])
            try:
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            except OSError:
                pass
        else:
            event.update(proto="raw", hex=data[:4096].hex())
        log(event)


def tcp_loop() -> None:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", TCP_PORT))
    s.listen(128)
    while True:
        conn, peer = s.accept()
        threading.Thread(target=handle, args=(conn, peer), daemon=True).start()


def main() -> None:
    os.makedirs(os.path.dirname(EVENTS), mode=0o700, exist_ok=True)
    threading.Thread(target=dns_loop, daemon=True).start()
    log({"kind": "sinkhole_start"})
    tcp_loop()


if __name__ == "__main__":
    main()
