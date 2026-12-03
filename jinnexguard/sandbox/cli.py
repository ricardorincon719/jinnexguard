"""`jinnexguard-sandbox`: preparar y revisar el sandbox de `jinnexguard --sandbox`.

  jinnexguard-sandbox setup            build the VM image on this machine (once)
  jinnexguard-sandbox setup --force    rebuild it (e.g. after upgrading JinnexGuard)
  jinnexguard-sandbox status           is everything in place?
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from jinnexguard import __version__
from jinnexguard.sandbox import Config, SandboxUnavailable, preflight


def _status(config: Config) -> int:
    from jinnexguard.sandbox.build import image_meta
    print(f"image: {config.image}")
    print(f"key:   {config.key}")
    print(f"runs:  {config.runs}")
    try:
        print("built: " + json.dumps(json.loads(image_meta(config).read_text())))
    except (OSError, ValueError):
        print("built: (no image.json)")
    try:
        preflight(config)
    except SandboxUnavailable as exc:
        print(f"not ready: {exc}")
        return 1
    print("ready: jinnexguard <target> --sandbox will work")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="jinnexguard-sandbox",
        description="Prepare the disposable VM used by `jinnexguard --sandbox` (Linux with KVM). "
                    "Everything stays on this machine: the image is built here from Debian's "
                    "official cloud image, with an SSH key generated here that only JinnexGuard "
                    "uses to drive its own VMs over 127.0.0.1.")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)
    setup = sub.add_parser("setup", help="build the sandbox image (downloads ~350 MB, a few minutes)")
    setup.add_argument("--force", action="store_true", help="rebuild even if an image exists")
    setup.add_argument("--debian-image", type=Path, metavar="QCOW2",
                       help=argparse.SUPPRESS)   # para pruebas: no baja Debian (no se verifica)
    sub.add_parser("status", help="show where the sandbox lives and whether it is ready")
    args = parser.parse_args(argv)

    config = Config.from_env()
    if args.command == "status":
        return _status(config)
    from jinnexguard.sandbox.build import build
    try:
        build(config, force=args.force, debian=args.debian_image)
    except SandboxUnavailable as exc:
        print(f"jinnexguard-sandbox: {exc}", file=sys.stderr)
        return 1
    return _status(config)


if __name__ == "__main__":
    sys.exit(main())
