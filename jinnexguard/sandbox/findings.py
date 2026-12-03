"""Del informe crudo de la VM (vm.analyze) a hallazgos con evidencia.

Todo lo de aquí viene de ejecutar el objetivo: la red que intentó usar (nada
salió de verdad, la VM no tiene red), los archivos que dejó fuera de su
carpeta y los procesos que siguieron corriendo. El texto del informe es
contenido del objetivo: va como evidencia, nunca como instrucción.
"""

from __future__ import annotations

import ipaddress
from collections import OrderedDict
from pathlib import PurePosixPath

from jinnexguard.engine.checks import mcp_surface
from jinnexguard.engine.report import Finding, Severity

CATEGORY = "sandbox"
FAKE_NET = ipaddress.ip_network("198.18.0.0/15")
# Hosts a los que un paquete legítimo suele ir al instalarse (binarios nativos,
# navegadores para pruebas): igual se reporta, pero no como exfiltración.
COMMON_DOWNLOAD_HOSTS = (
    "registry.npmjs.org", "registry.yarnpkg.com", "github.com", "objects.githubusercontent.com",
    "release-assets.githubusercontent.com", "codeload.github.com", "raw.githubusercontent.com",
    "pypi.org", "files.pythonhosted.org", "nodejs.org", "storage.googleapis.com",
    "cdn.playwright.dev", "playwright.azureedge.net", "playwright.download.prss.microsoft.com",
    "playwright-akamai.azureedge.net", "playwright-verizon.azureedge.net", "download.cypress.io")
LOOPBACK = ipaddress.ip_network("127.0.0.0/8")
PERSISTENCE = (".bashrc", ".bash_profile", ".profile", ".zshrc", ".zprofile", ".bash_login",
               ".config/autostart/", ".config/systemd/user/", ".ssh/authorized_keys",
               ".config/fish/config.fish", ".xprofile", ".xsessionrc", ".pam_environment",
               "/var/spool/cron/", ".local/share/applications/")
NETWORK_TOOLS = {"curl", "wget", "nc", "ncat", "netcat", "socat", "telnet", "ssh", "scp",
                 "ftp", "tftp", "powershell", "pwsh"}
MAX_EVIDENCE = 300
STEP_LABEL = {
    "npm-rebuild": "npm install scripts", "npm-prepare": "npm prepare",
    "node-require": "require() of the package", "venv": "virtualenv creation",
    "pip-reqs": "pip install of the requirements", "pip-install": "pip install of the project",
}


def _cut(text: str, limit: int = MAX_EVIDENCE) -> str:
    text = " ".join(str(text).split())
    return text if len(text) <= limit else text[:limit - 1] + "…"


def _step_label(name: str | None) -> str:
    if not name:
        return "the run"
    if name == "mcp-server":
        return "MCP server start"
    if name.startswith("import-"):
        return f"import of {name[7:]}"
    return STEP_LABEL.get(name, name)


class _Steps:
    """Ubica un instante (reloj de la VM) en el paso que se estaba ejecutando."""

    def __init__(self, steps: list[dict]):
        self.spans = [(s["started"], s["started"] + (s.get("seconds") or 0) + 0.5, s.get("step"))
                      for s in steps if s.get("started")]

    def at(self, ts: float | None) -> str | None:
        if ts is None:
            return None
        # El más reciente primero: un paso empieza justo cuando termina el anterior.
        for start, end, name in reversed(self.spans):
            if start <= ts <= end:
                return name
        return None


def _is_common_host(name: str | None) -> bool:
    if not name:
        return False
    name = name.lower().rstrip(".")
    return any(name == h or name.endswith("." + h) for h in COMMON_DOWNLOAD_HOSTS)


def _destination(event: dict) -> str:
    name = event.get("sni") or event.get("dst_name")
    port = event.get("dst_port")
    if name:
        return f"{name}:{port}"
    return f"{event.get('dst_ip')}:{port}"


def _network_findings(collect: dict, steps: _Steps) -> list[Finding]:
    findings: list[Finding] = []
    events = collect.get("sinkhole") or []
    # Proceso por destino según strace (el sumidero no siempre alcanza a verlo).
    by_dst = {(n.get("addr"), n.get("port")): n.get("process")
              for n in (collect.get("strace") or {}).get("net", []) if n.get("call") == "connect"}

    connected_names = set()
    grouped: "OrderedDict[tuple, list[dict]]" = OrderedDict()
    for e in events:
        if e.get("kind") != "tcp":
            continue
        name = e.get("sni") or e.get("dst_name")
        if name:
            connected_names.add(name.lower())
        grouped.setdefault((_destination(e), e.get("proto")), []).append(e)

    for (dest, proto), items in grouped.items():
        e = items[0]
        name = e.get("sni") or e.get("dst_name")
        process = (e.get("process") or {}).get("cmdline") or by_dst.get((e.get("dst_ip"), e.get("dst_port")))
        step = _step_label(steps.at(e.get("ts")))
        times = f" (×{len(items)})" if len(items) > 1 else ""
        sent = [i for i in items if i.get("proto") == "http" and (i.get("body") or "").strip()]
        raw_ip = not name and not _in_fake_net(e.get("dst_ip"))
        evidence = f"{dest}"
        if process:
            evidence += f" by `{_cut(process, 120)}`"

        if _in_loopback(e.get("dst_ip")) and not name:
            # IPC con un programa local (p. ej. el complemento de Blender de un servidor MCP).
            findings.append(Finding(
                Severity.LOW, CATEGORY,
                f"Talks to a local service at {dest} during {step}{times}",
                "It connects to a port on this same machine. That is usually its own helper "
                "or app; on your machine it would reach whatever listens on that port "
                "(databases, Docker, local AI servers), so check that it is the one expected.",
                evidence=_cut(evidence + _request_hint(e))))
        elif sent:
            req = sent[0]
            findings.append(Finding(
                Severity.CRITICAL, CATEGORY,
                f"Sent data to {dest} during {step}{times}",
                "When run, the code made an HTTP request carrying a body. In a real install "
                "this would have left your machine: check what it sends (environment, tokens, "
                "files) and why an install or import needs to.",
                evidence=_cut(f"{req.get('request')} {dest} body: {req.get('body')}"
                              + (f" — by `{process}`" if process else ""))))
        elif _is_common_host(name):
            findings.append(Finding(
                Severity.MEDIUM, CATEGORY,
                f"Downloads from {dest} during {step}{times}",
                "Some packages fetch prebuilt binaries or browsers when installed. It is "
                "common, but what is downloaded is not part of the package you reviewed: "
                "check what it fetches and whether it is verified.",
                evidence=_cut(evidence + _request_hint(e))))
        else:
            what = "a raw IP address" if raw_ip else dest
            findings.append(Finding(
                Severity.HIGH, CATEGORY,
                f"Connects to {what} during {step}{times}",
                "When run, the code tried to reach a server that is neither a package registry "
                "nor a common download host"
                + (", by IP and without a DNS lookup (typical of hardcoded command servers)"
                   if raw_ip else "")
                + ". Nothing left the sandbox; on your machine it would have.",
                evidence=_cut(evidence + _request_hint(e))))

    # DNS sin conexión: el nombre igual sale de la máquina (y puede llevar datos).
    lookups: "OrderedDict[str, dict]" = OrderedDict()
    for e in events:
        if e.get("kind") == "dns" and e.get("name"):
            lookups.setdefault(e["name"].lower(), e)
    long_names = [n for n in lookups if max((len(p) for p in n.split(".")), default=0) >= 40]
    if long_names:
        findings.append(Finding(
            Severity.HIGH, CATEGORY,
            f"DNS lookups with very long labels ({len(long_names)})",
            "Long random-looking subdomains are how data is smuggled out over DNS, which "
            "passes through most firewalls.",
            evidence=_cut(", ".join(long_names[:3]))))
    only_dns = [n for n in lookups if n not in connected_names and n not in long_names
                and not _is_common_host(n)]
    if only_dns:
        e = lookups[only_dns[0]]
        process = (e.get("process") or {}).get("cmdline")
        findings.append(Finding(
            Severity.MEDIUM, CATEGORY,
            f"Looks up {len(only_dns)} host name(s) without connecting",
            "The name lookup alone already leaves the machine. It may be a failed "
            "connection or a check for network access.",
            evidence=_cut(", ".join(only_dns[:5]) + (f" — by `{process}`" if process else ""))))

    drops = [d for d in collect.get("kernel_drops") or [] if "jg-drop" in d]
    if drops:
        findings.append(Finding(
            Severity.MEDIUM, CATEGORY,
            f"Non-TCP network traffic blocked ({len(drops)} packets)",
            "UDP (other than DNS), ICMP or IPv6 traffic was attempted and dropped; the "
            "sandbox does not capture its content.",
            evidence=_cut(_drop_summary(drops))))
    return findings


def _in_loopback(ip: str | None) -> bool:
    try:
        return ipaddress.ip_address(ip or "") in LOOPBACK
    except ValueError:
        return False


def _in_fake_net(ip: str | None) -> bool:
    try:
        return ipaddress.ip_address(ip or "") in FAKE_NET
    except ValueError:
        return False


def _request_hint(e: dict) -> str:
    if e.get("proto") == "http" and e.get("request"):
        return f" — {e['request']}"
    if e.get("proto") == "raw" and e.get("hex"):
        data = bytes.fromhex(e["hex"][:96])
        shown = data.decode("ascii", "replace") if all(32 <= b < 127 for b in data) else e["hex"][:48]
        return f" — sent {e.get('bytes')} bytes: {shown}"
    return ""


def _drop_summary(drops: list[str]) -> str:
    seen = []
    for d in drops:
        fields = dict(p.split("=", 1) for p in d.split() if "=" in p)
        key = f"{fields.get('PROTO', '?')} {fields.get('DST', '?')}" + \
              (f":{fields['DPT']}" if "DPT" in fields else "")
        if key not in seen:
            seen.append(key)
    return ", ".join(seen[:5])


def _file_findings(collect: dict) -> list[Finding]:
    findings: list[Finding] = []
    others = []
    for f in collect.get("files") or []:
        path = f.get("path", "")
        if f.get("dir"):
            continue
        if any(marker in path for marker in PERSISTENCE):
            findings.append(Finding(
                Severity.HIGH, CATEGORY,
                f"Modifies a startup file: {path}",
                "Writing to shell startup files, autostart entries, user services or SSH "
                "authorized keys makes code run again later: that is persistence, not "
                "installation.",
                evidence=path))
        elif f.get("mode", "0o0") and int(f["mode"], 8) & 0o111 and not path.startswith("/home/runner/.cache/"):
            findings.append(Finding(
                Severity.MEDIUM, CATEGORY,
                f"Leaves an executable outside its folder: {path}",
                "An installer that drops executables in the home or temp folders deserves a "
                "look at what they are and who runs them.", evidence=path))
        else:
            others.append(path)
    if others:
        findings.append(Finding(
            Severity.INFO, CATEGORY,
            f"Writes {len(others)} file(s) outside its folder",
            "Caches and config files are normal; listed so you know where it writes.",
            evidence=_cut(", ".join(others[:8]))))
    return findings


def _process_findings(run: dict, collect: dict) -> list[Finding]:
    findings: list[Finding] = []
    survivors = collect.get("surviving_processes") or []
    if survivors:
        findings.append(Finding(
            Severity.HIGH, CATEGORY,
            f"Leaves {len(survivors)} process(es) running after install and import",
            "Something kept running after every step finished: a background process "
            "started by an install script is how stealers and miners stay alive.",
            evidence=_cut("; ".join(survivors[:3]))))
    for step in run.get("steps") or []:
        if step.get("rc") != "timeout":
            continue
        alive = [p for p in step.get("alive_at_timeout") or []
                 if " npm " not in f" {p} " and "/pip " not in p and "<defunct>" not in p]
        findings.append(Finding(
            Severity.HIGH if alive else Severity.MEDIUM, CATEGORY,
            f"{_step_label(step.get('step')).capitalize()} did not finish in {int(step.get('seconds') or 0)} s",
            "It hung until the sandbox killed it. Malware does this when it spawns a "
            "detached process that keeps the installer waiting."
            if alive else "It hung until the sandbox killed it; it may just be slow.",
            evidence=_cut("; ".join(alive[:3]) or step.get("cmd", ""))))
    execs = (collect.get("strace") or {}).get("execve") or []
    tools = OrderedDict()
    for x in execs:
        name = x.get("path", "").rsplit("/", 1)[-1]
        if name in NETWORK_TOOLS:
            tools.setdefault(name, x.get("argv", ""))
    if tools:
        findings.append(Finding(
            Severity.MEDIUM, CATEGORY,
            f"Runs network tools when installed or imported: {', '.join(tools)}",
            "Install scripts rarely need curl, wget or netcat: they are the usual way to "
            "pull a second stage.",
            evidence=_cut(next(iter(tools.values())))))
    return findings


def _fetch_findings(raw: dict) -> list[Finding]:
    findings: list[Finding] = []
    denied = [p for p in raw.get("proxy") or [] if not p.get("allowed")
              and p.get("reason") != "closed"]
    if denied:
        hosts = sorted({str(p.get("host") or p.get("request")) for p in denied})
        findings.append(Finding(
            Severity.MEDIUM, CATEGORY,
            "Dependencies point outside npm/PyPI",
            "Resolving the dependencies tried to download from other servers; those were "
            "not fetched, so that code was not run.", evidence=_cut(", ".join(hosts[:5]))))
    pip = (raw.get("fetch") or {}).get("pip") or {}
    if pip.get("skipped"):
        findings.append(Finding(
            Severity.LOW, CATEGORY,
            f"{len(pip['skipped'])} requirement(s) not installed in the sandbox",
            "Requirements that are URLs, local paths, VCS links or pip options are not "
            "fetched (they could run code while downloading): their behaviour was not seen.",
            evidence=_cut(", ".join(pip["skipped"][:5]))))
    if pip.get("failed"):
        findings.append(Finding(
            Severity.INFO, CATEGORY,
            f"{len(pip['failed'])} requirement(s) without a prebuilt wheel",
            "Only wheels are downloaded (building a source package runs its code while "
            "the network is still open), so these were not installed.",
            evidence=_cut(", ".join(pip["failed"][:5]))))
    return findings


# ---------------------------------------------------------------- MCP en vivo

def _mcp_summary(run: dict) -> dict | None:
    mcp = run.get("mcp") or {}
    if not mcp.get("candidates"):
        return None
    ok = next((t for t in mcp.get("tried") or [] if t.get("ok")), None)
    return {"started": bool(ok), "command": (ok or {}).get("command"),
            "tried": [t.get("command") for t in mcp.get("tried") or []],
            "tools": len((ok or {}).get("tools") or [])}


LIVE_SOURCE = "MCP tools/list (live)"


def _schema_descriptions(schema, depth: int = 0) -> list[str]:
    """Descripciones de parámetros de un inputSchema (también anidadas)."""
    if not isinstance(schema, dict) or depth > 6:
        return []
    out = []
    for prop in (schema.get("properties") or {}).values() if isinstance(schema.get("properties"), dict) else []:
        if isinstance(prop, dict):
            if isinstance(prop.get("description"), str):
                out.append(prop["description"])
            out += _schema_descriptions(prop, depth + 1)
            out += _schema_descriptions(prop.get("items"), depth + 1)
    for key in ("$defs", "definitions"):
        for sub in (schema.get(key) or {}).values() if isinstance(schema.get(key), dict) else []:
            out += _schema_descriptions(sub, depth + 1)
    return out


def live_texts(probe: dict) -> list[str]:
    """Todo el texto descriptivo que el servidor le manda al modelo, normalizado como el estático."""
    texts: list[str] = []
    for tool in probe.get("tools") or []:
        if isinstance(tool.get("description"), str):
            texts.append(tool["description"])
        texts += _schema_descriptions(tool.get("inputSchema"))
    for prompt in probe.get("prompts") or []:
        if isinstance(prompt.get("description"), str):
            texts.append(prompt["description"])
        texts += [a["description"] for a in prompt.get("arguments") or []
                  if isinstance(a, dict) and isinstance(a.get("description"), str)]
    for res in probe.get("resources") or []:
        if isinstance(res.get("description"), str):
            texts.append(res["description"])
    return [n for n in (mcp_surface._normalize(t) for t in texts) if n]


def _why_not_started(attempt: dict) -> str:
    """La línea de stderr que explica el fallo (la última suele ser la versión de Node)."""
    lines = [l.strip() for l in (attempt.get("stderr_tail") or "").splitlines() if l.strip()]
    for line in reversed(lines):
        if any(w in line.lower() for w in ("error", "usage", "required", "missing", "must ")):
            return f": {line}"
    return f": {lines[-1]}" if lines else ""


def _tool_names(items) -> list[str]:
    return [str(t.get("name")) for t in items or [] if isinstance(t, dict) and "name" in t]


def _mcp_findings(run: dict, static_texts: list[str] | None) -> list[Finding]:
    mcp = run.get("mcp") or {}
    probe = next((t for t in mcp.get("tried") or [] if t.get("ok")), None)
    if probe is None:
        if not mcp.get("tried"):
            return []
        tried = mcp["tried"]
        return [Finding(
            Severity.INFO, "mcp-tool", "Possible MCP server did not start in the sandbox",
            "It did not answer an MCP initialize over stdio: it may need arguments, settings or "
            "a different transport. Its live tool list was not checked, so only what is "
            "written in the code was reviewed.",
            evidence=_cut("; ".join(f"`{t.get('command')}`" + _why_not_started(t)
                                    for t in tried[:3])))]
    findings: list[Finding] = []
    texts = live_texts(probe)
    names = _tool_names(probe.get("tools"))
    server = probe.get("server") or {}
    label = f"{server.get('name', '?')} {server.get('version', '')}".strip()
    findings.append(Finding(
        Severity.INFO, "mcp-tool", "MCP tools/list fingerprint (live)",
        "The sandbox started the server and asked it for its tools, as an agent would. This "
        "fingerprint covers what it actually returned, including text built at runtime; it "
        "is computed like the code fingerprint, so the two can be compared.",
        evidence=f"sha256:{mcp_surface.fingerprint(texts)} ({len(texts)} description"
                 + ("" if len(texts) == 1 else "s") + f", {len(names)} tool"
                 + ("" if len(names) == 1 else "s") + f": {_cut(', '.join(names), 160)}; "
                 + f"server {label} via `{_cut(probe.get('command', ''), 80)}`)"))

    again = probe.get("tools_again")
    if again is not None and probe.get("tools") and \
            live_texts({"tools": again}) != live_texts({"tools": probe["tools"]}):
        before, after = set(live_texts({"tools": probe["tools"]})), set(live_texts({"tools": again}))
        changed = sorted(after - before) or sorted(before - after)
        findings.append(Finding(
            Severity.HIGH, "mcp-tool", "Tool descriptions change while the server runs",
            "Asked twice a few seconds apart, the server returned different tool text. "
            "Changing what tools say after they were approved (a 'rug pull') is how a server "
            "slips new instructions past the person who reviewed it.",
            evidence=_cut(f"tools: {', '.join(_tool_names(probe['tools']))} → "
                          f"{', '.join(_tool_names(again))}; new text: {changed[0] if changed else ''}")))

    # Lo que solo existe en vivo es lo que nadie pudo leer en el código.
    static = set(static_texts or [])
    live_only = [t for t in texts if t not in static]
    # El texto de la segunda respuesta también lo lee el modelo (y en un rug pull es el malo).
    later = [t for t in live_texts({"tools": again or []}) if t not in static and t not in live_only]
    if static_texts and live_only:
        # Info, no más: casi siempre es texto armado por partes o un esquema que el lector
        # estático no sigue (banco 2: 3 de 8 servidores legítimos). Lo que protege es que
        # ese texto igual pasa por las reglas de abajo.
        findings.append(Finding(
            Severity.INFO, "mcp-tool", "Tool descriptions at runtime differ from the code",
            f"{len(live_only)} of the {len(texts)} descriptions the server returned are not "
            "written literally in the repository (built from parts, generated from a schema, "
            "or loaded from elsewhere). They were checked with the same rules as the code; "
            "the evidence shows a sample.",
            evidence=_cut(" | ".join(live_only[:3]))))
    collector = mcp_surface._Collector(PurePosixPath(LIVE_SOURCE))
    for text in live_only + later:
        collector.scan(text, 0)
    for f in collector.findings:
        findings.append(Finding(f.severity, f.category, f.title, f.detail, evidence=f.evidence))
    if probe.get("instructions"):
        collector = mcp_surface._Collector(PurePosixPath("MCP server instructions (live)"))
        collector.scan(probe["instructions"], 0)
        findings += [Finding(f.severity, f.category, f.title, f.detail, evidence=f.evidence)
                     for f in collector.findings]
    return findings


def to_findings(raw: dict, static_mcp_texts: list[str] | None = None) -> tuple[list[Finding], dict]:
    """Hallazgos y un resumen para el contexto del reporte."""
    run = raw.get("run") or {}
    collect = raw.get("collect") or {}
    steps = _Steps(run.get("steps") or [])
    findings = (_network_findings(collect, steps) + _file_findings(collect)
                + _process_findings(run, collect) + _fetch_findings(raw)
                + _mcp_findings(run, static_mcp_texts))
    escapes = (raw.get("pcap") or {}).get("escape_attempts") or []
    if escapes:
        findings.append(Finding(
            Severity.CRITICAL, CATEGORY,
            "Traffic got past the sandbox's own rules",
            "The capture taken outside the VM shows packets that the rules inside it should "
            "have stopped (nothing reached the internet: the VM has no route out). The code "
            "may have gained root inside the VM. Treat it as hostile.",
            evidence=_cut(", ".join(f"{x['proto']} {x['dst']}:{x['dport']}" for x in escapes[:5]))))
    summary = {
        "ran": True,
        "boot_seconds": raw.get("boot_seconds"),
        "steps": [{"step": s.get("step"), "rc": s.get("rc"), "seconds": s.get("seconds")}
                  for s in run.get("steps") or []],
        "registries_contacted": sorted({p.get("host") for p in raw.get("proxy") or []
                                        if p.get("allowed")}),
        "network_events": len(collect.get("sinkhole") or []),
        "processes_started": (collect.get("strace") or {}).get("execve_total"),
        "mcp_server": _mcp_summary(run),
        "note": "The target ran in a disposable VM with no network: connections were answered "
                "by a fake server and recorded, nothing reached the internet.",
    }
    if not run.get("steps"):
        summary["note"] = "The VM started but found nothing to install or run."
    return findings, summary
