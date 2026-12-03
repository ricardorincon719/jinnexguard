"""Un análisis dinámico en una VM desechable (lado del HOST).

1. Capa qcow2 nueva sobre la imagen base (se tira al terminar).
2. QEMU con `restrict=on`: la VM no llega a nada real. Las únicas salidas son
   el SSH del arnés (hostfwd) y el proxy de descarga (guestfwd -> proxy_conn.py),
   que solo deja pasar los registros y se cierra antes de ejecutar nada.
3. `filter-dump` graba todo el tráfico de la tarjeta en un pcap: es la prueba,
   tomada desde fuera de la VM, de que nada intentó salir por otro lado.
4. Fases dentro de la VM con guest/analyze.py: prepare, fetch, close, run, collect.

Lo que devuelve la VM es DATO del código analizado: si este llegó a root dentro
de la VM puede mentir. El pcap y el registro del proxy los escribe el host.
"""

from __future__ import annotations

import io
import json
import os
import shutil
import socket
import struct
import subprocess
import tarfile
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
GUEST_DIR = HERE / "guest"
BOOT_TIMEOUT = 90
GUEST_IP = "10.0.2.15"
PROXY_IP = "10.0.2.100"
PROXY_PORT = 3128
# Lo que nunca se copia a la VM: no hace falta y pesa.
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__"}


class SandboxError(RuntimeError):
    pass


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class VM:
    def __init__(self, image: Path, key: Path, workdir: Path, memory_mb: int = 2048):
        self.image, self.key, self.dir, self.memory = image, key, workdir, memory_mb
        self.port = _free_port()
        self.disk = workdir / "disk.qcow2"
        self.pcap = workdir / "net.pcap"
        self.proxy_log = workdir / "proxy.jsonl"
        self.proxy_closed = workdir / "proxy.closed"
        self.pidfile = workdir / "qemu.pid"

    # -- ciclo de vida
    def start(self) -> float:
        subprocess.run(["qemu-img", "create", "-q", "-f", "qcow2", "-F", "qcow2",
                        "-b", str(self.image), str(self.disk)], check=True)
        proxy_cmd = f"python3 -I {HERE / 'proxy_conn.py'} {self.proxy_log} {self.proxy_closed}"
        for p in (proxy_cmd, str(self.dir)):
            if "," in p:
                raise SandboxError(f"path with a comma is not supported: {p}")
        netdev = (f"user,id=n0,restrict=on,hostfwd=tcp:127.0.0.1:{self.port}-:22,"
                  f"guestfwd=tcp:{PROXY_IP}:{PROXY_PORT}-cmd:{proxy_cmd}")
        t0 = time.time()
        subprocess.run([
            "qemu-system-x86_64", "-enable-kvm", "-cpu", "host", "-smp", "2", "-m", str(self.memory),
            "-drive", f"file={self.disk},if=virtio,format=qcow2",
            "-netdev", netdev, "-device", "virtio-net-pci,netdev=n0",
            "-object", f"filter-dump,id=f0,netdev=n0,file={self.pcap}",
            "-display", "none", "-serial", f"file:{self.dir / 'serial.log'}",
            "-pidfile", str(self.pidfile), "-daemonize"], check=True)
        while time.time() - t0 < BOOT_TIMEOUT:
            if self.ssh("true", timeout=5, check=False).returncode == 0:
                return round(time.time() - t0, 1)
            time.sleep(1)
        raise SandboxError("the sandbox VM did not boot in time")

    def stop(self) -> None:
        pid = self._pid()
        if pid is None:
            return
        if self._alive(pid):
            self.ssh("sudo poweroff", timeout=10, check=False)
            for _ in range(30):
                if not self._alive(pid):
                    break
                time.sleep(1)
            else:
                os.kill(pid, 15)
                time.sleep(1)
        # Sin pidfile, un segundo stop() no puede matar un proceso ajeno con el PID reusado.
        self.pidfile.unlink(missing_ok=True)

    def _pid(self) -> int | None:
        try:
            return int(self.pidfile.read_text().strip())
        except (OSError, ValueError):
            return None

    @staticmethod
    def _alive(pid: int) -> bool:
        try:
            os.kill(pid, 0)
            return True
        except OSError:
            return False

    # -- comunicación
    def ssh(self, cmd: str, timeout: int = 60, check: bool = True, stdin: bytes | None = None,
            ) -> subprocess.CompletedProcess:
        full = ["ssh", "-i", str(self.key), "-p", str(self.port),
                "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
                "-o", "LogLevel=ERROR", "-o", "BatchMode=yes", "-o", "ConnectTimeout=5",
                "sandbox@127.0.0.1", cmd]
        try:
            p = subprocess.run(full, input=stdin, capture_output=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            # Al arrancar, hostfwd acepta antes de que sshd conteste: no es un error.
            p = subprocess.CompletedProcess(full, 255, b"", b"timeout")
        if check and p.returncode != 0:
            raise SandboxError(f"sandbox command failed ({p.returncode}): {cmd}\n"
                               f"{p.stderr.decode(errors='replace')[-1000:]}")
        return p

    def push_tar(self, data: bytes, dest: str) -> None:
        self.ssh(f"sudo mkdir -p {dest} && sudo tar -C {dest} --no-same-owner -xf -",
                 timeout=300, stdin=data)

    def phase(self, name: str, timeout: int) -> dict:
        p = self.ssh(f"sudo python3 -I /opt/jinnexguard/analyze.py {name}", timeout=timeout)
        lines = p.stdout.decode(errors="replace").strip().splitlines()
        try:
            return json.loads(lines[-1])
        except (IndexError, ValueError):
            raise SandboxError(f"phase {name}: no JSON from the sandbox") from None


def tar_dir(path: Path) -> bytes:
    """Tar del repo sin .git ni dependencias instaladas; sin seguir enlaces."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        for root, dirs, files in os.walk(path, followlinks=False):
            dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
            for name in dirs + files:
                full = Path(root, name)
                tar.add(full, arcname=str(full.relative_to(path)), recursive=False)
    return buf.getvalue()


# ---------------------------------------------------------------- pcap

def pcap_escapes(pcap: Path) -> dict:
    """Paquetes que la VM intentó mandar fuera de lo permitido (visto desde el host)."""
    allowed = 0
    escapes: list[dict] = []
    try:
        data = pcap.read_bytes()
    except OSError:
        return {"read": False}
    if len(data) < 24:
        return {"read": False}
    endian = "<" if data[:4] == b"\xd4\xc3\xb2\xa1" else ">"
    off = 24
    while off + 16 <= len(data):
        _, _, incl, _ = struct.unpack(endian + "IIII", data[off:off + 16])
        pkt = data[off + 16:off + 16 + incl]
        off += 16 + incl
        if len(pkt) < 34 or pkt[12:14] != b"\x08\x00":        # solo IPv4
            continue
        ihl = (pkt[14] & 0x0F) * 4
        proto = pkt[23]
        src, dst = socket.inet_ntoa(pkt[26:30]), socket.inet_ntoa(pkt[30:34])
        if src != GUEST_IP:
            continue
        l4 = pkt[14 + ihl:]
        sport, dport = struct.unpack("!HH", l4[:4]) if proto in (6, 17) and len(l4) >= 4 else (0, 0)
        if dst.startswith("224.") or dst == "255.255.255.255" or \
                (proto == 17 and dst == "10.0.2.2" and dport == 67):     # DHCP (también renovación)
            allowed += 1                                          # multicast/DHCP del kernel
            continue
        if proto == 6 and dst == "10.0.2.2" and sport == 22:      # SSH del arnés
            allowed += 1
            continue
        if proto == 6 and dst == PROXY_IP and dport == PROXY_PORT:
            allowed += 1
            continue
        if len(escapes) < 100:
            escapes.append({"dst": dst, "proto": {6: "tcp", 17: "udp", 1: "icmp"}.get(proto, proto),
                            "dport": dport})
    return {"read": True, "allowed_packets": allowed, "escape_attempts": escapes}


# ---------------------------------------------------------------- análisis

def analyze(repo: Path, image: Path, key: Path, runs_dir: Path, keep: bool = False) -> dict:
    runs_dir.mkdir(parents=True, exist_ok=True)
    workdir = Path(tempfile.mkdtemp(prefix="run-", dir=runs_dir))
    vm = VM(image, key, workdir)
    report: dict = {"workdir": str(workdir)}
    try:
        report["boot_seconds"] = vm.start()
        # El arnés va primero, antes de que haya código analizado en la VM.
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as tar:
            tar.add(GUEST_DIR / "analyze.py", arcname="analyze.py")
        vm.push_tar(buf.getvalue(), "/opt/jinnexguard")
        vm.push_tar(tar_dir(repo), "/home/runner/repo")
        report["prepare"] = vm.phase("prepare", 60)
        report["fetch"] = vm.phase("fetch", 900)
        vm.proxy_closed.touch()
        report["close"] = vm.phase("close", 60)
        report["run"] = vm.phase("run", 1800)
        report["collect"] = vm.phase("collect", 300)
    finally:
        vm.stop()
        report["proxy"] = _read_jsonl(vm.proxy_log)
        report["pcap"] = pcap_escapes(vm.pcap)
        if not keep:
            shutil.rmtree(workdir, ignore_errors=True)
    return report


def _read_jsonl(path: Path) -> list[dict]:
    try:
        return [json.loads(l) for l in path.read_text().splitlines() if l.strip()]
    except (OSError, ValueError):
        return []


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser(description="Run a repo in the JinnexGuard sandbox VM.")
    ap.add_argument("repo", type=Path)
    ap.add_argument("--image", type=Path, required=True)
    ap.add_argument("--key", type=Path, required=True)
    ap.add_argument("--runs-dir", type=Path, required=True)
    ap.add_argument("--keep", action="store_true")
    a = ap.parse_args()
    print(json.dumps(analyze(a.repo, a.image, a.key, a.runs_dir, a.keep), indent=2, ensure_ascii=False))
