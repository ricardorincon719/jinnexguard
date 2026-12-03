"""Análisis dinámico (`--sandbox`): ejecuta el objetivo en una VM desechable sin red.

Es lo único de JinnexGuard que ejecuta código del objetivo, y lo hace solo
dentro de la VM (QEMU/KVM, Linux). Configuración por variables de entorno:

  JINNEXGUARD_SANDBOX_DIR    carpeta base (por defecto ~/.local/share/jinnexguard/sandbox)
  JINNEXGUARD_SANDBOX_IMAGE  imagen base (por defecto <dir>/sandbox-base.qcow2)
  JINNEXGUARD_SANDBOX_KEY    llave SSH del arnés (por defecto <dir>/sandbox_ed25519)
  JINNEXGUARD_SANDBOX_RUNS   dónde van las capas de cada análisis (por defecto <dir>/runs)
"""

from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

from jinnexguard.engine.report import Finding, Report, Severity


PROBE_FILE = "jinnexguard-probe.json"


class SandboxUnavailable(RuntimeError):
    pass


@dataclass(frozen=True)
class Config:
    image: Path
    key: Path
    runs: Path

    @classmethod
    def from_env(cls) -> "Config":
        base = Path(os.environ.get("JINNEXGUARD_SANDBOX_DIR")
                    or Path.home() / ".local/share/jinnexguard/sandbox")
        return cls(image=Path(os.environ.get("JINNEXGUARD_SANDBOX_IMAGE") or base / "sandbox-base.qcow2"),
                   key=Path(os.environ.get("JINNEXGUARD_SANDBOX_KEY") or base / "sandbox_ed25519"),
                   runs=Path(os.environ.get("JINNEXGUARD_SANDBOX_RUNS") or base / "runs"))


def preflight(config: Config) -> None:
    """Falla con un mensaje claro si falta algo para arrancar la VM."""
    if not sys.platform.startswith("linux"):
        raise SandboxUnavailable("--sandbox needs Linux with KVM")
    for tool in ("qemu-system-x86_64", "qemu-img", "ssh"):
        if shutil.which(tool) is None:
            raise SandboxUnavailable(f"--sandbox needs {tool} (install QEMU and OpenSSH)")
    if not os.access("/dev/kvm", os.R_OK | os.W_OK):
        raise SandboxUnavailable("--sandbox needs access to /dev/kvm (add your user to the kvm group)")
    if not config.image.is_file():
        raise SandboxUnavailable(f"sandbox image not found: {config.image} "
                                 "(run once: jinnexguard-sandbox setup)")
    if not config.key.is_file():
        raise SandboxUnavailable(f"sandbox SSH key not found: {config.key} "
                                 "(run: jinnexguard-sandbox setup)")
    # La imagen lleva horneados el sumidero y las reglas: si cambiaron, está vieja.
    from jinnexguard.sandbox.build import guest_fingerprint, image_meta
    try:
        built = json.loads(image_meta(config).read_text()).get("guest")
    except (OSError, ValueError):
        built = None
    if built != guest_fingerprint():
        raise SandboxUnavailable("the sandbox image was built by another version of JinnexGuard "
                                 "(run: jinnexguard-sandbox setup --force)")


def runnable(root: Path) -> bool:
    """¿Hay algo que el sandbox sepa instalar o ejecutar? (npm o Python)."""
    return any((root / name).is_file() for name in ("package.json", "setup.py", "pyproject.toml")) \
        or any(root.glob("requirements*.txt")) or any(root.glob("requirements/*.txt"))


def package_project(ecosystem: str, name: str, version: str | None, dest: Path) -> Path:
    """Proyecto mínimo que solo depende del paquete: así se ve lo que hace al instalarse."""
    dest.mkdir(parents=True, exist_ok=True)
    # La VM lee esto para importar el paquete después de instalarlo.
    (dest / PROBE_FILE).write_text(json.dumps({"ecosystem": ecosystem, "name": name}))
    if ecosystem == "npm":
        (dest / "package.json").write_text(json.dumps(
            {"name": "jinnexguard-sandbox-probe", "version": "0.0.0", "private": True,
             "dependencies": {name: version or "latest"}}))
    else:
        (dest / "requirements.txt").write_text(f"{name}=={version}\n" if version else f"{name}\n")
    return dest


def run(report: Report, root: Path, *, package: tuple[str, str, str | None] | None = None,
        config: Config | None = None, static_mcp_texts: list[str] | None = None) -> None:
    """Ejecuta `root` (o el paquete) en la VM y agrega los hallazgos a `report`."""
    from jinnexguard.sandbox import findings as sandbox_findings
    from jinnexguard.sandbox import vm

    config = config or Config.from_env()
    if not package and not runnable(root):
        report.add(Finding(
            Severity.INFO, "sandbox", "Nothing for the sandbox to run",
            "The sandbox installs and imports npm and Python projects (package.json, "
            "setup.py, pyproject.toml, requirements). This target has none, so it was not "
            "run: binaries, Windows programs and downloads linked from the README are not "
            "covered."))
        report.context["sandbox"] = {"ran": False, "reason": "no npm or Python project found"}
        return
    try:
        preflight(config)
    except SandboxUnavailable as exc:
        report.errors.append(f"sandbox: {exc}")
        return
    try:
        if package:
            with tempfile.TemporaryDirectory(prefix="jinnexguard-probe-") as tmp:
                raw = vm.analyze(package_project(*package, Path(tmp)), config.image,
                                 config.key, config.runs)
        else:
            raw = vm.analyze(root, config.image, config.key, config.runs)
    except Exception as exc:          # VM que no arranca, fase sin JSON, timeout…
        report.errors.append(f"sandbox: {type(exc).__name__}: {exc}")
        return
    found, summary = sandbox_findings.to_findings(raw, static_mcp_texts)
    for finding in found:
        report.add(finding)
    report.context["sandbox"] = summary
