"""Build the distributable Gehlen desktop application.

Modes:
  --mode pyinstaller  (default)  one-folder windowed app via PyInstaller.
                                 Requires: pip install pyinstaller
  --mode zipapp                  dependency-free fallback archive:
                                 python dist/gehlen.pyz gui

Weight optimizations:
  * Tor is bundled SLIM: only the tor binary itself (the Expert Bundle's
    pluggable transports, tor-gencert and geoip data — ~65 MiB — are
    excluded; hidden services need none of them).
  * Unused stdlib areas (unittest/pydoc/pip/setuptools/turtle/...) are
    excluded from the PyInstaller payload.
  * POSIX builds are stripped.

Examples:
  python scripts/build_app.py
  python scripts/build_app.py --mode zipapp
"""

from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
import zipapp
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src"
APP_NAME = "gehlen"

EXCLUDE_MODULES = [
    "unittest", "test", "pydoc", "pydoc_topics", "pip", "setuptools",
    "pkg_resources", "distutils", "lib2to3", "turtle", "tkinter.test",
    "tkinter.tix", "ctypes.test", "xmlrpc", "ftplib", "imaplib", "poplib",
]


def _dir_size(path: Path) -> int:
    return sum(p.stat().st_size for p in path.rglob("*") if p.is_file())


def prepare_slim_tor() -> Path | None:
    """Stage only the tor binary (tools/tor-staged layout for --add-data).

    Returns the staging root to bundle as ``tools/tor``, or None.
    """
    bundle = ROOT / "tools" / "tor"
    if not bundle.is_dir():
        return None
    names = ["tor.exe", "tor"] if sys.platform.startswith("win") else ["tor", "tor.exe"]
    src_bin = None
    for name in names:
        for path in bundle.rglob(name):
            if path.is_file():
                src_bin = path
                break
        if src_bin:
            break
    if src_bin is None:
        print("WARNING: tools/tor exists but no tor binary found; bundling nothing")
        return None
    stage = ROOT / "build" / "tor-slim"
    if stage.exists():
        shutil.rmtree(stage)
    dest_dir = stage / "tor"
    dest_dir.mkdir(parents=True)
    shutil.copy2(src_bin, dest_dir / src_bin.name)
    saved = _dir_size(bundle) - _dir_size(stage)
    print(
        f"bundling slim tor: {src_bin.name} ({src_bin.stat().st_size / 1048576:.1f} MiB); "
        f"excluded {saved / 1048576:.1f} MiB of Expert Bundle extras"
    )
    return stage


def build_pyinstaller(dist: Path) -> Path:
    cmd = [
        sys.executable, "-m", "PyInstaller",
        "--noconfirm", "--clean",
    ]
    if not sys.platform.startswith("win"):
        cmd.append("--windowed")
        cmd.append("--strip")
    else:
        cmd.append("--windowed")
    cmd += [
        "--name", APP_NAME,
        "--paths", str(SRC),
        "--distpath", str(dist),
        "--workpath", str(ROOT / "build" / "pyinstaller"),
        "--specpath", str(ROOT / "build"),
    ]
    for mod in EXCLUDE_MODULES:
        cmd += ["--exclude-module", mod]
    slim = prepare_slim_tor()
    if slim is not None:
        sep = ";" if sys.platform.startswith("win") else ":"
        cmd += ["--add-data", f"{slim}{sep}tools/tor"]
    cmd.append(str(ROOT / "packaging" / "launcher.py"))
    print("+", " ".join(cmd))
    subprocess.run(cmd, cwd=ROOT, check=True)
    exe_name = "gehlen.exe" if sys.platform.startswith("win") else "gehlen"
    exe = dist / APP_NAME / exe_name
    total = _dir_size(dist / APP_NAME) / 1048576 if (dist / APP_NAME).exists() else -1
    print(f"application folder: {total:.1f} MiB unpacked")
    return exe


def build_zipapp(dist: Path) -> Path:
    staging = ROOT / "build" / "zipapp-src"
    if staging.exists():
        shutil.rmtree(staging)
    shutil.copytree(SRC / "schat", staging / "schat")
    (staging / "__main__.py").write_text(
        "import sys\nfrom schat.cli import main\nraise SystemExit(main(sys.argv[1:]))\n",
        encoding="utf-8",
    )
    dist.mkdir(parents=True, exist_ok=True)
    out = dist / "gehlen.pyz"
    zipapp.create_archive(staging, target=out, interpreter=sys.executable, compressed=True)
    return out


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=["pyinstaller", "zipapp"], default="pyinstaller")
    parser.add_argument("--dist", default=str(ROOT / "dist"))
    args = parser.parse_args()
    dist = Path(args.dist)
    if args.mode == "pyinstaller":
        try:
            import PyInstaller  # noqa: F401
        except ImportError:
            print("PyInstaller is not installed; falling back to zipapp.\n"
                  "Install it with: pip install pyinstaller")
            out = build_zipapp(dist)
        else:
            out = build_pyinstaller(dist)
    else:
        out = build_zipapp(dist)
    size_mb = out.stat().st_size / (1048576) if out.is_file() else -1
    print(f"built: {out} ({size_mb:.1f} MiB)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
