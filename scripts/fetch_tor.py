"""Download and unpack the official Tor Expert Bundle into tools/tor/.

The bundle is the supported way to ship a real `tor` daemon next to the
application: it contains tor, pluggable transports and geoip data signed
by the Tor Project.  This script downloads the Windows x86_64 bundle
(default), Linux x86_64, or macOS aarch64 bundle, unpacks it under
``tools/tor/`` (git-ignored), and verifies that the bundled binary runs.

Usage:
    python scripts/fetch_tor.py [--version 16.0.4] [--url <override>]
    python scripts/fetch_tor.py --expected-sha256 <digest>

After fetching, tor_manager.find_tor_executable() picks the bundled
binary up automatically, and builds made with scripts/build_app.py
include it when present (--add-data tools/tor).
"""

from __future__ import annotations

import argparse
import hashlib
import platform
import shutil
import subprocess
import sys
import tarfile
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TOOLS_TOR = ROOT / "tools" / "tor"
CACHE = ROOT / "tools" / "cache"

BUNDLE_PATTERNS = {
    ("win32", "AMD64"): "tor-expert-bundle-windows-x86_64-{v}.tar.gz",
    ("win32", "x86"): "tor-expert-bundle-windows-i686-{v}.tar.gz",
    ("linux", "x86_64"): "tor-expert-bundle-linux-x86_64-{v}.tar.gz",
    ("linux", "aarch64"): "tor-expert-bundle-linux-aarch64-{v}.tar.gz",
    ("darwin", "arm64"): "tor-expert-bundle-macos-aarch64-{v}.tar.gz",
    ("darwin", "x86_64"): "tor-expert-bundle-macos-x86_64-{v}.tar.gz",
}


def default_url(version: str) -> str:
    key = (sys.platform, platform.machine())
    pattern = BUNDLE_PATTERNS.get(key)
    if pattern is None:
        raise SystemExit(f"no known expert-bundle pattern for {key}; pass --url")
    return f"https://dist.torproject.org/torbrowser/{version}/{pattern.format(v=version)}"


def sha256_of(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", default="16.0.4", help="Tor Browser / bundle version")
    parser.add_argument("--url", default=None, help="override bundle URL")
    parser.add_argument("--expected-sha256", default=None)
    parser.add_argument("--force", action="store_true", help="re-download even if present")
    parser.add_argument("--dest", default=str(TOOLS_TOR),
                        help="unpack destination (default: tools/tor)")
    args = parser.parse_args()

    dest = Path(args.dest)
    url = args.url or default_url(args.version)
    CACHE.mkdir(parents=True, exist_ok=True)
    archive = CACHE / Path(url).name
    if args.force or not archive.exists():
        print(f"downloading {url}")
        urllib.request.urlretrieve(url, archive)
    digest = sha256_of(archive)
    print(f"archive sha256: {digest} ({archive.stat().st_size / 1e6:.1f} MB)")
    if args.expected_sha256 and digest.lower() != args.expected_sha256.lower():
        print("ERROR: sha256 mismatch", file=sys.stderr)
        return 1

    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True)
    print(f"unpacking -> {dest}")
    with tarfile.open(archive, "r:gz") as tf:
        tf.extractall(dest, filter="data")

    tor_exe = find_extracted_tor(dest)
    if tor_exe is None:
        print("ERROR: no tor binary found in bundle", file=sys.stderr)
        return 1
    out = subprocess.run([str(tor_exe), "--version"], capture_output=True, text=True, timeout=60)
    print(f"bundled tor: {tor_exe}")
    print((out.stdout or out.stderr).strip().splitlines()[0] if (out.stdout or out.stderr) else "")
    if out.returncode != 0:
        return 1
    print(f"OK: real tor binary bundled under {dest}/")
    return 0


def find_extracted_tor(dest: Path = TOOLS_TOR) -> Path | None:
    names = ["tor.exe", "tor"] if sys.platform.startswith("win") else ["tor", "tor.exe"]
    for name in names:
        for path in dest.rglob(name):
            if path.is_file():
                return path
    return None


if __name__ == "__main__":
    raise SystemExit(main())
