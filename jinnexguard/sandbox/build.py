"""Construye la imagen del sandbox EN LA MÁQUINA DEL USUARIO (una vez).

1. Baja la imagen cloud oficial de Debian 13 y comprueba su SHA-512 contra la
   lista SHA512SUMS de cloud.debian.org (ambas por HTTPS).
2. Genera una llave SSH NUEVA solo para esta instalación: es la que usa
   JinnexGuard para hablar con sus propias VMs por 127.0.0.1. Nunca sale de la
   máquina y no se publica en ningún lado.
3. Arranca Debian con cloud-init (NoCloud servido por HTTP desde 127.0.0.1)
   para crear el usuario del arnés con esa llave, y con red real instala las
   herramientas y el sumidero (guest/provision.sh).
4. Apaga, comprime y deja la imagen de solo lectura + image.json con la
   huella de los archivos de guest/ (si cambian, hay que reconstruir).

Aquí no entra código analizado: la red real solo se usa para armar la imagen.
"""

from __future__ import annotations

import hashlib
import http.server
import io
import json
import os
import shutil
import subprocess
import tarfile
import tempfile
import threading
import time
import urllib.request
from pathlib import Path

from jinnexguard import __version__
from jinnexguard.sandbox import Config, SandboxUnavailable

DEBIAN_DIR = "https://cloud.debian.org/images/cloud/trixie/latest/"
DEBIAN_IMAGE = "debian-13-genericcloud-amd64.qcow2"
GUEST_DIR = Path(__file__).resolve().parent / "guest"
DISK_SIZE = "12G"
BOOT_TIMEOUT = 240


def guest_fingerprint() -> str:
    """Huella de lo que se hornea en la imagen (no incluye analyze.py: va en cada análisis)."""
    h = hashlib.sha256()
    for f in sorted(GUEST_DIR.iterdir()):
        if f.is_file() and f.name != "analyze.py" and not f.name.endswith(".pyc"):
            h.update(f.name.encode() + b"\0" + f.read_bytes() + b"\0")
    return h.hexdigest()[:16]


def _say(msg: str) -> None:
    print(f"[sandbox setup] {msg}", flush=True)


# ---------------------------------------------------------------- 1. Debian

def _fetch(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": f"jinnexguard/{__version__}"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return r.read()


def expected_sha512(sums: str, name: str) -> str:
    for line in sums.splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[1] == name:
            return parts[0].lower()
    raise SandboxUnavailable(f"{name} is not listed in Debian's SHA512SUMS")


def download_debian(dest_dir: Path) -> Path:
    """Baja (o reusa, si el hash coincide) la imagen de Debian verificada."""
    expected = expected_sha512(_fetch(DEBIAN_DIR + "SHA512SUMS").decode(), DEBIAN_IMAGE)
    dest = dest_dir / DEBIAN_IMAGE
    if dest.is_file() and _sha512(dest) == expected:
        _say(f"Debian image already downloaded and verified: {dest}")
        return dest
    part = dest.with_suffix(".part")
    _say(f"downloading {DEBIAN_DIR}{DEBIAN_IMAGE} …")
    h = hashlib.sha512()
    req = urllib.request.Request(DEBIAN_DIR + DEBIAN_IMAGE,
                                 headers={"User-Agent": f"jinnexguard/{__version__}"})
    with urllib.request.urlopen(req, timeout=60) as r, open(part, "wb") as f:
        while chunk := r.read(1 << 20):
            h.update(chunk)
            f.write(chunk)
    if h.hexdigest() != expected:
        part.unlink(missing_ok=True)
        raise SandboxUnavailable("the Debian image does not match its SHA-512: not used")
    part.replace(dest)
    _say("Debian image verified (SHA-512)")
    return dest


def _sha512(path: Path) -> str:
    h = hashlib.sha512()
    with open(path, "rb") as f:
        while chunk := f.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


# ---------------------------------------------------------------- 2. llave

def make_key(path: Path) -> str:
    """Llave nueva (sin frase: la usa un programa, solo contra 127.0.0.1)."""
    for p in (path, path.with_suffix(".pub")):
        p.unlink(missing_ok=True)
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "jinnexguard-sandbox",
                    "-f", str(path)], check=True)
    os.chmod(path, 0o600)
    return path.with_suffix(".pub").read_text().strip()


# ---------------------------------------------------------------- 3. semilla

def seed_files(pubkey: str) -> dict[str, bytes]:
    user_data = "\n".join([
        "#cloud-config",
        "hostname: sandbox",
        "users:",
        "  - name: sandbox",
        "    shell: /bin/bash",
        "    sudo: ALL=(ALL) NOPASSWD:ALL",
        "    lock_passwd: true",
        "    ssh_authorized_keys:",
        f"      - {pubkey}",
        "ssh_pwauth: false",
        "disable_root: true",
        "",
    ])
    meta = f"instance-id: jinnexguard-{int(time.time())}\nlocal-hostname: sandbox\n"
    return {"/user-data": user_data.encode(), "/meta-data": meta.encode(), "/vendor-data": b""}


class _SeedServer:
    """HTTP en 127.0.0.1 con los tres archivos de NoCloud; la VM lo ve en 10.0.2.2."""

    def __init__(self, files: dict[str, bytes]):
        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                body = files.get(self.path)
                self.send_response(200 if body is not None else 404)
                self.send_header("Content-Length", str(len(body or b"")))
                self.end_headers()
                self.wfile.write(body or b"")

            def log_message(self, *args):
                pass

        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.httpd.server_address[1]
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def close(self):
        self.httpd.shutdown()


# ---------------------------------------------------------------- 4. armar

def build(config: Config | None = None, *, force: bool = False, debian: Path | None = None) -> Path:
    from jinnexguard.sandbox import vm

    config = config or Config.from_env()
    for tool in ("qemu-system-x86_64", "qemu-img", "ssh", "ssh-keygen"):
        if shutil.which(tool) is None:
            raise SandboxUnavailable(f"setup needs {tool} (install QEMU and OpenSSH)")
    if not os.access("/dev/kvm", os.R_OK | os.W_OK):
        raise SandboxUnavailable("setup needs access to /dev/kvm (add your user to the kvm group)")
    if config.image.exists() and not force:
        raise SandboxUnavailable(f"the sandbox image already exists: {config.image} "
                                 "(use --force to rebuild it)")
    base_dir = config.image.parent
    base_dir.mkdir(parents=True, exist_ok=True)
    config.runs.mkdir(parents=True, exist_ok=True)

    debian = debian or download_debian(base_dir)
    work = Path(tempfile.mkdtemp(prefix="build-", dir=config.runs))
    key = work / "key"
    pubkey = make_key(key)
    disk = work / "disk.qcow2"
    seed = _SeedServer(seed_files(pubkey))
    machine = vm.VM(debian, key, work)
    try:
        _say("preparing the disk")
        subprocess.run(["qemu-img", "convert", "-O", "qcow2", str(debian), str(disk)], check=True)
        subprocess.run(["qemu-img", "resize", "-q", str(disk), DISK_SIZE], check=True)
        _say("first boot (cloud-init creates the harness user with the new key)")
        t0 = time.time()
        subprocess.run([
            "qemu-system-x86_64", "-enable-kvm", "-cpu", "host", "-smp", "2", "-m", "2048",
            "-drive", f"file={disk},if=virtio,format=qcow2,discard=unmap",
            "-netdev", f"user,id=n0,hostfwd=tcp:127.0.0.1:{machine.port}-:22",
            "-device", "virtio-net-pci,netdev=n0",
            "-smbios", f"type=1,serial=ds=nocloud;s=http://10.0.2.2:{seed.port}/",
            "-display", "none", "-serial", f"file:{work / 'serial.log'}",
            "-pidfile", str(machine.pidfile), "-daemonize"], check=True)
        while machine.ssh("true", timeout=5, check=False).returncode != 0:
            if time.time() - t0 > BOOT_TIMEOUT:
                raise SandboxUnavailable(f"the build VM did not boot (see {work / 'serial.log'})")
            time.sleep(2)
        machine.ssh("sudo cloud-init status --wait >/dev/null 2>&1 || true", timeout=300, check=False)

        _say("installing tools and the network sinkhole (a few minutes)")
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as tar:
            for f in sorted(GUEST_DIR.iterdir()):
                if f.is_file() and not f.name.endswith(".pyc"):
                    tar.add(f, arcname=f.name)
        machine.push_tar(buf.getvalue(), "/tmp/jg")
        p = machine.ssh("sudo bash /tmp/jg/provision.sh > /tmp/provision.log 2>&1; echo rc=$?; "
                        "tail -20 /tmp/provision.log", timeout=1800, check=False)
        output = p.stdout.decode(errors="replace")
        if "rc=0" not in output:
            raise SandboxUnavailable("provisioning the sandbox image failed:\n" + output[-2000:])
        _say("shutting down and compressing")
        machine.stop()

        new = config.image.with_name(config.image.name + ".new")
        new.unlink(missing_ok=True)
        subprocess.run(["qemu-img", "convert", "-O", "qcow2", "-c", str(disk), str(new)], check=True)
        os.chmod(new, 0o444)
        if config.image.exists():
            os.chmod(config.image, 0o644)
        new.replace(config.image)
        shutil.copyfile(key, config.key)
        os.chmod(config.key, 0o600)
        meta = {"jinnexguard": __version__, "guest": guest_fingerprint(),
                "debian": debian.name, "debian_sha512": _sha512(debian),
                "built": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
        image_meta(config).write_text(json.dumps(meta, indent=2) + "\n")
        _say(f"ready: {config.image}")
        return config.image
    finally:
        seed.close()
        machine.stop()
        shutil.rmtree(work, ignore_errors=True)


def image_meta(config: Config) -> Path:
    return config.image.with_name("image.json")
