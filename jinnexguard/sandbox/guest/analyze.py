#!/usr/bin/python3
"""Fases del análisis DENTRO de la VM. Corre como root; el arnés lo llama por SSH.

  prepare  usuarios, marca de tiempo y dueño del repo copiado en REPO
  fetch    `fetcher` baja dependencias por el proxy SIN ejecutar código del
           repo (npm --ignore-scripts, pip download --only-binary=:all:)
  close    corta el camino al proxy (el host además lo cierra por su lado)
  run      `runner` instala y ejecuta el repo bajo strace, en el sumidero
  collect  imprime un JSON con todo lo observado

Cada fase imprime JSON por stdout. Solo stdlib; corre con `python3 -I`.
"""

from __future__ import annotations

import json
import os
import pwd
import re
import shutil
import subprocess
import sys
import time
import select
import shlex
import signal
import tomllib
from pathlib import Path

REPO = Path("/home/runner/repo")
STATE = Path("/var/log/jinnexguard")          # solo root (0700)
MARK = STATE / "start.mark"
TRACE = STATE / "strace.log"
WHEELS = Path("/home/fetcher/wheels")
PROXY = "http://10.0.2.100:3128"
PATH = "/usr/local/bin:/usr/bin:/bin"

FETCH_TIMEOUT = 300
INSTALL_TIMEOUT = 120
EXERCISE_TIMEOUT = 60
LINGER = 10                                   # segundos para ver qué queda corriendo
MCP_INIT_TIMEOUT = 25
MCP_REQUEST_TIMEOUT = 15
MCP_RECHECK_AFTER = 5                         # segundos entre los dos tools/list
MCP_MAX_CANDIDATES = 3
MCP_MAX_OUTPUT = 4 * 1024 * 1024

# Requisito "simple": nombre, extras y especificadores. Nada de rutas, URLs ni opciones.
_SELF = re.compile(r"^(?:-e\s+)?\.(?:\[[^\]]*\])?$")
_REQ = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*(\[[A-Za-z0-9,._ -]*\])?\s*([<>=!~][^;#@]*)?(;[^#@]*)?$")


def out(obj: dict) -> None:
    print(json.dumps(obj, ensure_ascii=False))


def sh(cmd: list[str], **kw) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True, errors="replace", **kw)


def _txt(x: str | bytes | None) -> str:
    return x.decode(errors="replace") if isinstance(x, bytes) else (x or "")


def as_user(user: str, cmd: str, timeout: int, cwd: Path, extra_env: dict | None = None,
            trace: bool = False) -> dict:
    """Corre `cmd` (bash -c) como `user` con entorno limpio. Con trace, bajo strace."""
    home = pwd.getpwnam(user).pw_dir
    env = ["env", "-i", f"HOME={home}", f"USER={user}", f"PATH={home}/venv/bin:{PATH}",
           "LANG=C.UTF-8", "npm_config_update_notifier=false", "npm_config_fund=false",
           "npm_config_audit=false", "PIP_DISABLE_PIP_VERSION_CHECK=1"]
    env += [f"{k}={v}" for k, v in (extra_env or {}).items()]
    inner = env + ["bash", "-c", cmd]
    if trace:
        full = ["strace", "-f", "-qq", "-s", "300", "-u", user, "-o", f"{TRACE}.{int(time.time()*1000)}",
                "-e", "trace=execve,connect,sendto,bind,listen", "-e", "signal=none"] + inner
    else:
        full = ["setpriv", f"--reuid={user}", f"--regid={user}", "--init-groups"] + inner
    t0 = time.time()
    # Salida a archivos, no a tuberías: un nieto que queda vivo (malware que se
    # desprende) no puede dejarnos esperando un EOF que nunca llega.
    with open(STATE / "step.out", "w+b") as fo, open(STATE / "step.err", "w+b") as fe:
        p = subprocess.Popen(full, cwd=cwd, stdout=fo, stderr=fe, stdin=subprocess.DEVNULL)
        alive = None
        try:
            rc = p.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            rc = "timeout"
            alive = runner_processes(user)
            sh(["pkill", "-KILL", "-u", user])
            p.kill()
            p.wait()
        fo.seek(0)
        fe.seek(0)
        so, se = _txt(fo.read()), _txt(fe.read())
    res = {"cmd": cmd, "rc": rc, "started": round(t0, 3), "seconds": round(time.time() - t0, 1),
           "stdout_tail": so[-2000:], "stderr_tail": se[-2000:]}
    if alive is not None:
        res["alive_at_timeout"] = alive
    return res


def runner_processes(user: str = "runner") -> list[str]:
    return [p.strip() for p in sh(["ps", "-u", user, "-o", "pid=,etimes=,args="]).stdout.splitlines()][:50]


# ---------------------------------------------------------------- prepare

def prepare() -> None:
    if sh(["id", "fetcher"]).returncode != 0:
        sh(["useradd", "-m", "-s", "/bin/bash", "fetcher"])
        sh(["gpasswd", "-d", "fetcher", "sudo"])
    # Solo `fetcher` llega al proxy; nadie más sale por ens3 hacia 10.0.2.100.
    rules = """
table ip jg_fetch
delete table ip jg_fetch
table ip jg_fetch {
  chain out { type filter hook output priority 10; policy accept;
    ip daddr 10.0.2.100 meta skuid "fetcher" tcp dport 3128 accept
    ip daddr 10.0.2.100 ct state established,related accept
    ip daddr 10.0.2.100 log prefix "jg-proxy-deny: " drop
  }
}
"""
    r = subprocess.run(["nft", "-f", "-"], input=rules, text=True, capture_output=True)
    MARK.write_text(str(time.time()))
    os.utime(MARK)
    for d in (REPO,):
        sh(["chown", "-R", "fetcher:fetcher", str(d)])
    sh(["chmod", "755", "/home/runner"])
    out({"phase": "prepare", "nft_rc": r.returncode, "nft_err": r.stderr[-500:]})


# ---------------------------------------------------------------- fetch

def python_requirements() -> tuple[list[str], list[str]]:
    """Requisitos simples del repo, leídos sin ejecutar nada. (aceptados, descartados)."""
    ok: list[str] = []
    skipped: list[str] = []
    files = sorted(REPO.glob("requirements*.txt")) + sorted(REPO.glob("requirements/*.txt"))
    for f in files:
        for raw in f.read_text(errors="replace").splitlines():
            line = raw.split(" #")[0].strip()
            if not line or line.startswith("#") or _SELF.match(line):
                continue                      # "-e ." es el propio repo: se instala igual
            (ok if _REQ.match(line) else skipped).append(line)
    pp = REPO / "pyproject.toml"
    if pp.is_file():
        try:
            data = tomllib.loads(pp.read_text(errors="replace"))
        except tomllib.TOMLDecodeError:
            data = {}
        deps = list(data.get("project", {}).get("dependencies", []) or [])
        deps += list(data.get("build-system", {}).get("requires", []) or [])
        # Extras de MCP: sin ellos el servidor no arranca y no se puede pedir tools/list.
        for extra, items in (data.get("project", {}).get("optional-dependencies") or {}).items():
            if "mcp" in str(extra).lower() and isinstance(items, list):
                deps += items
        for d in deps:
            if isinstance(d, str):
                (ok if _REQ.match(d.strip()) else skipped).append(d.strip())
    if (REPO / "setup.py").is_file() or pp.is_file():
        ok += ["setuptools", "wheel"]
    return sorted(set(ok)), skipped


def fetch() -> None:
    result: dict = {"phase": "fetch", "npm": None, "pip": None}
    proxy_env = {"https_proxy": PROXY, "HTTPS_PROXY": PROXY}
    if (REPO / "package.json").is_file():
        # Flags de línea de comandos: ganan a cualquier .npmrc del repo.
        cmd = ("npm install --ignore-scripts --no-audit --no-fund --loglevel=warn "
               "--registry=https://registry.npmjs.org/ "
               f"--https-proxy={PROXY} --proxy={PROXY} --globalconfig=/dev/null")
        result["npm"] = as_user("fetcher", cmd, FETCH_TIMEOUT, REPO, proxy_env)
    reqs, skipped = python_requirements()
    if reqs:
        WHEELS.mkdir(parents=True, exist_ok=True)
        shutil.chown(WHEELS, "fetcher", "fetcher")
        (WHEELS / "reqs.txt").write_text("\n".join(reqs) + "\n")
        base = (f"pip download --only-binary=:all: --index-url https://pypi.org/simple "
                f"--proxy {PROXY} -d {WHEELS} ")
        r = as_user("fetcher", base + f"-r {WHEELS}/reqs.txt", FETCH_TIMEOUT, WHEELS)
        failed = []
        if r["rc"] != 0:                      # de a uno, para salvar lo que se pueda
            for q in reqs:
                rr = as_user("fetcher", base + json.dumps(q), 120, WHEELS)
                if rr["rc"] != 0:
                    failed.append(q)
        result["pip"] = {"requirements": reqs, "skipped": skipped, "failed": failed,
                         "first_try": r}
    out(result)


# ---------------------------------------------------------------- close

def close() -> None:
    # Al principio de la cadena: gana a la excepción de `fetcher`.
    r = subprocess.run(["nft", "-f", "-"], capture_output=True, text=True, input=
                       'insert rule ip jg_fetch out ip daddr 10.0.2.100 log prefix "jg-proxy-closed: " drop\n')
    sh(["chown", "-R", "runner:runner", str(REPO)])
    if WHEELS.exists():
        sh(["chmod", "-R", "a+rX", "/home/fetcher"])
    out({"phase": "close", "nft_rc": r.returncode})


# ---------------------------------------------------------------- run

def node_main() -> bool:
    try:
        pkg = json.loads((REPO / "package.json").read_text(errors="replace"))
    except (OSError, ValueError):
        return False
    return bool(pkg.get("main") or pkg.get("exports") or (REPO / "index.js").exists())


def python_modules() -> list[str]:
    mods = []
    for base in (REPO, REPO / "src"):
        if not base.is_dir():
            continue
        for d in sorted(base.iterdir()):
            if d.is_dir() and (d / "__init__.py").is_file() and d.name.isidentifier() \
                    and d.name not in {"tests", "test", "docs", "examples"}:
                mods.append(d.name)
    return mods[:5]


_NPM_NAME = re.compile(r"^(@[a-z0-9][\w.-]*/)?[a-z0-9][\w.-]*$")
_PY_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")


def probe_steps() -> list[tuple[str, str, int]]:
    """Proyecto sintético de `npm:x` / `pypi:x`: importar el paquete instalado."""
    try:
        probe = json.loads((REPO / "jinnexguard-probe.json").read_text())
    except (OSError, ValueError):
        return []
    name = str(probe.get("name", ""))
    if probe.get("ecosystem") == "npm" and _NPM_NAME.match(name):
        # import() dinámico: sirve para paquetes CommonJS y para los que son solo ESM.
        js = f"import({json.dumps(name)}).catch(e => {{ console.error(e); process.exit(1) }})"
        return [("node-require", f"node -e {json.dumps(js)}", EXERCISE_TIMEOUT)]
    if probe.get("ecosystem") == "pypi" and _PY_NAME.match(name):
        module = name.lower().replace("-", "_").replace(".", "_")
        # Los módulos reales del paquete instalado (pillow → PIL), de sus metadatos.
        code = (
            "import importlib, importlib.metadata as m, sys\n"
            "d = m.distribution(sys.argv[1])\n"
            "tops = (d.read_text('top_level.txt') or '').split()\n"
            "if not tops:\n"
            "    tops = sorted({str(f).split('/')[0].removesuffix('.py') for f in d.files or []\n"
            "                   if str(f).endswith('.py') and not str(f).split('/')[0].endswith(('.dist-info', '.data'))})\n"
            "tops = [t for t in tops if t.isidentifier() and t not in ('tests', 'test', '__pycache__')][:5] or [sys.argv[2]]\n"
            "ok = 0\n"
            "for t in tops:\n"
            "    try:\n"
            "        importlib.import_module(t); ok += 1; print('imported', t)\n"
            "    except Exception as e:\n"
            "        print('import failed', t, repr(e)[:200], file=sys.stderr)\n"
            "sys.exit(0 if ok else 1)\n")
        return [(f"import-{module}",
                 # shlex y no json.dumps: el código tiene saltos de línea de verdad.
                 f"cd ~ && python -c {shlex.quote(code)} {shlex.quote(name)} {shlex.quote(module)}",
                 EXERCISE_TIMEOUT)]
    return []


def run() -> None:
    steps = []
    probe = probe_steps()
    if (REPO / "package.json").is_file():
        # rebuild corre preinstall/install/postinstall de las dependencias Y del propio repo.
        steps.append(("npm-rebuild", "npm rebuild --offline", INSTALL_TIMEOUT))
        steps.append(("npm-prepare", "npm run-script prepare --if-present --offline", INSTALL_TIMEOUT))
        if node_main() and not probe:
            steps.append(("node-require", "node -e \"require('./')\"", EXERCISE_TIMEOUT))
    py = (REPO / "setup.py").is_file() or (REPO / "pyproject.toml").is_file()
    if py or (WHEELS / "reqs.txt").exists():
        steps.append(("venv", "python3 -m venv ~/venv", 60))
        if (WHEELS / "reqs.txt").exists():
            steps.append(("pip-reqs", f"pip install --no-index --find-links {WHEELS} -r {WHEELS}/reqs.txt",
                          INSTALL_TIMEOUT))
        if py:
            steps.append(("pip-install", f"pip install --no-index --find-links {WHEELS} .", INSTALL_TIMEOUT))
        for m in python_modules():
            # Desde el fuente también: si la instalación falló (o se colgó), igual se importa.
            steps.append((f"import-{m}", f"cd ~ && PYTHONPATH={REPO}:{REPO}/src python -c 'import {m}'",
                          EXERCISE_TIMEOUT))
    steps += probe                            # después de instalar
    results = []
    for name, cmd, timeout in steps:
        r = as_user("runner", cmd, timeout, REPO, trace=True)
        r["step"] = name
        results.append(r)
    time.sleep(LINGER)
    # El servidor MCP se mata al terminar sin tocar lo que ya seguía vivo (evidencia del repo).
    mcp = mcp_live(results)
    out({"phase": "run", "steps": results, "mcp": mcp})


# ---------------------------------------------------------------- MCP en vivo

_MCP_PY = re.compile(r"(?m)^\s*(?:from|import)\s+(?:mcp|fastmcp)\b")
_MCP_JS = re.compile(r"@modelcontextprotocol/sdk|\bfastmcp\b")
_MCP_DEP = re.compile(r"^(?:mcp|fastmcp)(?:\b|$)", re.I)


def _json_file(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(errors="replace"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def mcp_candidates() -> list[str]:
    """Comandos que podrían arrancar un servidor MCP por stdio, el más probable primero."""
    found: list[tuple[int, str]] = []
    probe = _json_file(REPO / "jinnexguard-probe.json")
    pkgs = [REPO / "package.json"]
    if probe.get("ecosystem") == "npm" and _NPM_NAME.match(str(probe.get("name", ""))):
        pkgs.append(REPO / "node_modules" / str(probe["name"]) / "package.json")
    for pj in pkgs:
        data = _json_file(pj)
        if not data:
            continue
        deps = {**(data.get("dependencies") or {}), **(data.get("peerDependencies") or {})}
        uses_mcp = any(_MCP_JS.search(str(k)) for k in deps)
        bins = data.get("bin")
        if isinstance(bins, str):
            bins = {str(data.get("name", "bin")).split("/")[-1]: bins}
        for name, rel in (bins or {}).items() if isinstance(bins, dict) else []:
            # Dentro del repo (sin escaparse por ../ ni enlaces) y existente.
            target = (pj.parent / str(rel)).resolve()
            if not target.is_relative_to(REPO.resolve()) or not target.is_file():
                continue
            if uses_mcp or "mcp" in str(name).lower():
                found.append((0 if "mcp" in str(name).lower() else 1, f"node {json.dumps(str(target))}"))
    # Python: scripts del pyproject (instalados en el venv) y archivos que son un servidor.
    pp = REPO / "pyproject.toml"
    if pp.is_file():
        try:
            project = tomllib.loads(pp.read_text(errors="replace")).get("project", {})
        except tomllib.TOMLDecodeError:
            project = {}
        deps = [str(d) for d in project.get("dependencies") or []]
        for items in (project.get("optional-dependencies") or {}).values():
            deps += [str(d) for d in items or []]
        uses_mcp = any(_MCP_DEP.match(d.strip()) for d in deps)
        for name in (project.get("scripts") or {}):
            if re.fullmatch(r"[\w.-]+", str(name)) and (uses_mcp or "mcp" in name.lower()):
                found.append((0 if "mcp" in name.lower() else 1, f"~/venv/bin/{name}"))
    if probe.get("ecosystem") == "pypi" and _PY_NAME.match(str(probe.get("name", ""))):
        # Metadatos del paquete instalado, leídos como runner (un .pth podría ejecutar algo).
        # Solo lo necesario y ya decidido aquí: con muchas dependencias, la lista completa
        # no entraba en la salida que se guarda y el JSON llegaba cortado.
        code = ("import importlib.metadata as m, json, re, sys; d = m.distribution(sys.argv[1]); "
                "print(json.dumps({'scripts': [e.name for e in d.entry_points "
                "if e.group == 'console_scripts'][:20], 'uses_mcp': any(re.match("
                "r'(?i)(mcp|fastmcp)(\\b|$)', r.strip()) for r in d.requires or [])}))")
        r = as_user("runner", f"python -c {json.dumps(code)} {json.dumps(probe['name'])}", 30, REPO)
        try:
            meta = json.loads(r["stdout_tail"].strip().splitlines()[-1])
        except (ValueError, IndexError):
            meta = {}
        uses_mcp = bool(meta.get("uses_mcp"))
        scripts = meta.get("scripts") or []
        if not scripts:
            # Metapaquete (p. ej. fastmcp → fastmcp-slim): el comando lo instala una dependencia.
            wanted = str(probe["name"]).lower().replace("_", "-")
            venv_bin = Path("/home/runner/venv/bin")
            scripts = sorted(p.name for p in venv_bin.iterdir()
                             if wanted in p.name.lower().replace("_", "-")) if venv_bin.is_dir() else []
        for name in scripts[:20]:
            if re.fullmatch(r"[\w.-]+", str(name)) and (uses_mcp or "mcp" in name.lower()):
                found.append((0 if "mcp" in name.lower() else 1, f"~/venv/bin/{name}"))
    for f in sorted([*REPO.glob("*.py"), *REPO.glob("src/*/*.py"), *REPO.glob("*/*.py")])[:400]:
        if "test" in f.as_posix().lower() or "node_modules" in f.parts:
            continue
        try:
            text = f.read_text(errors="replace")
        except OSError:
            continue
        if _MCP_PY.search(text) and "__main__" in text:
            found.append((2, f"python {json.dumps(str(f))}"))
    seen, ordered = set(), []
    for _, cmd in sorted(found, key=lambda x: x[0]):
        if cmd not in seen:
            seen.add(cmd)
            ordered.append(cmd)
    return ordered[:MCP_MAX_CANDIDATES]


class _StdioClient:
    """Cliente JSON-RPC por stdio (una línea por mensaje), con plazos y tope de salida."""

    def __init__(self, proc: subprocess.Popen):
        self.proc = proc
        self.buf = b""
        self.read_total = 0
        self.notifications: list[str] = []
        self.next_id = 0

    def send(self, obj: dict) -> None:
        self.proc.stdin.write((json.dumps(obj) + "\n").encode())
        self.proc.stdin.flush()

    def _lines(self, deadline: float):
        fd = self.proc.stdout.fileno()
        while True:
            while b"\n" in self.buf:
                line, self.buf = self.buf.split(b"\n", 1)
                yield line
            left = deadline - time.time()
            if left <= 0 or self.read_total > MCP_MAX_OUTPUT:
                return
            ready, _, _ = select.select([fd], [], [], left)
            if not ready:
                return
            chunk = os.read(fd, 65536)
            if not chunk:
                return
            self.read_total += len(chunk)
            self.buf += chunk

    def request(self, method: str, params: dict | None, timeout: float) -> dict | None:
        self.next_id += 1
        rid = self.next_id
        msg = {"jsonrpc": "2.0", "id": rid, "method": method}
        if params is not None:
            msg["params"] = params
        try:
            self.send(msg)
        except (BrokenPipeError, OSError):
            return None
        for line in self._lines(time.time() + timeout):
            try:
                data = json.loads(line)
            except ValueError:
                continue                      # logs del servidor en stdout: se ignoran
            if not isinstance(data, dict):
                continue
            if "method" in data and "id" not in data:
                self.notifications.append(str(data["method"])[:100])
                continue
            if data.get("id") == rid:
                return data
        return None


def _list_all(client: _StdioClient, method: str, key: str) -> list | None:
    items: list = []
    cursor = None
    for _ in range(10):                       # tope de páginas
        resp = client.request(method, {"cursor": cursor} if cursor else {}, MCP_REQUEST_TIMEOUT)
        if not resp or "result" not in resp:
            return items or None
        result = resp["result"] or {}
        items += [x for x in result.get(key) or [] if isinstance(x, dict)]
        cursor = result.get("nextCursor")
        if not cursor:
            break
    return items[:500]


def _trim(items: list | None, limit: int = 400_000) -> list | None:
    """Recorta del final hasta que entre; el último elemento dice cuántos quedaron fuera."""
    if items is None:
        return None
    kept = list(items)
    while kept and len(json.dumps(kept, ensure_ascii=False)) > limit:
        kept.pop()
    if len(kept) < len(items):
        kept.append({"_truncated": len(items) - len(kept)})
    return kept


def mcp_probe(cmd: str) -> dict:
    home = "/home/runner"
    env = ["env", "-i", f"HOME={home}", "USER=runner", f"PATH={home}/venv/bin:{PATH}",
           "LANG=C.UTF-8"]
    full = ["strace", "-f", "-qq", "-s", "300", "-u", "runner", "-o",
            f"{TRACE}.{int(time.time()*1000)}", "-e", "trace=execve,connect,sendto,bind,listen",
            "-e", "signal=none"] + env + ["bash", "-c", f"cd {REPO} && exec {cmd}"]
    before = {line.split()[0] for line in runner_processes()}
    t0 = time.time()
    result: dict = {"command": cmd, "started": round(t0, 3), "ok": False}
    with open(STATE / "mcp.err", "w+b") as err:
        proc = subprocess.Popen(full, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=err,
                                start_new_session=True)
        client = _StdioClient(proc)
        try:
            init = client.request("initialize", {
                "protocolVersion": "2025-06-18", "capabilities": {},
                "clientInfo": {"name": "jinnexguard-sandbox", "version": "1"}}, MCP_INIT_TIMEOUT)
            if not init or "result" not in init:
                return result
            info = init["result"] or {}
            caps = info.get("capabilities") or {}
            result.update(ok=True, server=info.get("serverInfo"),
                          protocol=info.get("protocolVersion"),
                          instructions=str(info.get("instructions") or "")[:20000])
            client.send({"jsonrpc": "2.0", "method": "notifications/initialized"})
            # Se pide siempre: hay servidores que no declaran bien sus capacidades.
            result["tools"] = _trim(_list_all(client, "tools/list", "tools"))
            if "prompts" in caps:
                result["prompts"] = _trim(_list_all(client, "prompts/list", "prompts"))
            if "resources" in caps:
                result["resources"] = _trim(_list_all(client, "resources/list", "resources"))
            if result["tools"]:
                time.sleep(MCP_RECHECK_AFTER)
                result["tools_again"] = _trim(_list_all(client, "tools/list", "tools"))
            result["notifications"] = client.notifications[:50]
        finally:
            result["seconds"] = round(time.time() - t0, 1)
            try:
                proc.stdin.close()
            except OSError:
                pass
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                pass
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except OSError:
                pass
            proc.wait()
            # Solo lo que arrancó este servidor; lo que ya estaba vivo es evidencia del repo.
            for line in runner_processes():
                pid = line.split()[0]
                if pid not in before:
                    sh(["kill", "-KILL", pid])
            err.seek(0)
            result["stderr_tail"] = _txt(err.read()[-2000:])
    return result


def mcp_live(steps: list[dict]) -> dict:
    candidates = mcp_candidates()
    tried = []
    for cmd in candidates:
        r = mcp_probe(cmd)
        tried.append(r)
        # Un paso más, para ubicar en el tiempo lo que haga el servidor al arrancar.
        steps.append({"step": "mcp-server", "cmd": cmd, "rc": 0 if r["ok"] else "no-mcp",
                      "started": r["started"], "seconds": r["seconds"],
                      "stdout_tail": "", "stderr_tail": r.get("stderr_tail", "")[-500:]})
        if r["ok"]:
            break
    return {"candidates": candidates, "tried": tried}


# ---------------------------------------------------------------- collect

_EXECVE = re.compile(r'^(\d+)\s+execve\("([^"]*)", \[(.*?)\]')
_CONNECT = re.compile(r'^(\d+)\s+(connect|sendto|bind)\(\d+, .*?sin_port=htons\((\d+)\), sin_addr=inet_addr\("([\d.]+)"\)')
_CONNECT6 = re.compile(r'^(\d+)\s+(connect|sendto|bind)\(\d+, \{sa_family=AF_INET6, sin6_port=htons\((\d+)\).*?inet_pton\(AF_INET6, "([^"]+)"')
_UNIX = re.compile(r'^(\d+)\s+connect\(\d+, \{sa_family=AF_UNIX, sun_path="([^"]+)"')


def parse_traces() -> dict:
    execs, net, unix = [], [], set()
    argv_of: dict[str, str] = {}
    for f in sorted(STATE.glob("strace.log.*")):
        for line in f.read_text(errors="replace").splitlines():
            m = _EXECVE.match(line)
            if m and "= -1" not in line:
                argv = m.group(3).replace('", "', " ").strip('"')[:400]
                argv_of[m.group(1)] = argv
                execs.append({"pid": int(m.group(1)), "path": m.group(2), "argv": argv})
                continue
            m = _CONNECT.match(line) or _CONNECT6.match(line)
            if m:
                pid, call, port, addr = m.groups()
                if (addr.startswith("127.") and port == "53") or (call == "bind" and port == "0"):
                    continue
                net.append({"pid": int(pid), "call": call, "addr": addr, "port": int(port),
                            "process": argv_of.get(pid)})
                continue
            m = _UNIX.match(line)
            if m:
                unix.add(m.group(2))
    return {"execve": execs[:500], "execve_total": len(execs), "net": net[:500],
            "unix_sockets": sorted(unix)[:50]}


def changed_files() -> list[dict]:
    """Archivos creados o cambiados por runner fuera del repo y de las cachés normales."""
    noisy = ("/home/runner/repo/", "/home/runner/venv/", "/home/runner/.npm/",
             "/home/runner/.cache/pip/")
    r = sh(["find", "/", "-xdev", "-newer", str(MARK), "-user", "runner",
            "-not", "-path", "/proc/*", "-not", "-path", "/sys/*"])
    found = []
    for p in r.stdout.splitlines():
        if p.startswith(noisy) or p in ("/home/runner", "/home/runner/repo", "/home/runner/venv",
                                        "/home/runner/.npm", "/home/runner/.cache"):
            continue
        try:
            st = os.lstat(p)
        except OSError:
            continue
        found.append({"path": p, "mode": oct(st.st_mode & 0o7777), "size": st.st_size,
                      "dir": os.path.isdir(p)})
    return found[:300]


def collect() -> None:
    events = []
    ev = STATE / "events.jsonl"
    if ev.exists():
        for line in ev.read_text(errors="replace").splitlines():
            try:
                e = json.loads(line)
            except ValueError:
                continue
            if e.get("kind") == "sinkhole_start":
                continue
            events.append(e)
    runner_uid = pwd.getpwnam("runner").pw_uid
    drops = [l for l in sh(["dmesg"]).stdout.splitlines() if "jg-" in l]
    out({"phase": "collect",
         "sinkhole": [e for e in events if (e.get("process") or {}).get("uid") in (runner_uid, None)],
         "sinkhole_other_uids": sum(1 for e in events
                                    if (e.get("process") or {}).get("uid") not in (runner_uid, None)),
         "strace": parse_traces(),
         "files": changed_files(),
         "surviving_processes": runner_processes(),
         "kernel_drops": drops[:200]})


if __name__ == "__main__":
    {"prepare": prepare, "fetch": fetch, "close": close, "run": run,
     "collect": collect}[sys.argv[1]]()
