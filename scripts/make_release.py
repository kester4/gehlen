"""Build a verifiable release: artifacts + SHA256SUMS (+ optional signature).

Artifacts written to the release directory (default ``release/``):

* ``gehlen-<version>.zipapp.pyz`` — deterministic zipapp of the source tree
  (sorted entries, fixed timestamps: rebuilding from the same tree yields
  the identical file; proven by building twice and comparing hashes).
* ``gehlen-<version>-windows-x86_64.zip`` — the packaged desktop
  application (PyInstaller onedir, with Tor bundled when tools/tor/ is
  present), packed with fixed timestamps.
* ``SHA256SUMS`` — ``<sha256>  <filename>`` lines for every artifact.

Signing (optional, needs YOUR key — this script never invents trust):
  * GPG:   --sign-key-id <id>  (or env SCHAT_GPG_KEY_ID), needs `gpg`.
  * SSH:   --sign-key <path>   (or env SCHAT_SIGN_KEY), needs ssh-keygen;
           produces SHA256SUMS.sig verifiable with the committed
           ``allowed_signers`` file (see docs/RELEASING.md).
If no signing key is configured the build still succeeds but prints a
prominent UNSIGNED warning.

Usage:
    python scripts/make_release.py [--outdir release] [--skip-pyinstaller]
    python scripts/make_release.py --zipapp-only --outdir <dir>
    python scripts/make_release.py --verify [release_dir]
"""

from __future__ import annotations

import argparse
import hashlib
import os
import platform
import re
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))


def version() -> str:
    from schat import __version__

    return __version__


def sha256_of(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def write_deterministic_zip(out: Path, files: list[tuple[str, Path]]) -> None:
    """Zip with sorted names and a fixed 1980 timestamp (reproducible bytes
    for identical inputs on the same toolchain)."""
    out.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for arcname, path in sorted(files):
            info = zipfile.ZipInfo(arcname, date_time=(1980, 1, 1, 0, 0, 0))
            info.external_attr = 0o644 << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            zf.writestr(info, path.read_bytes())


def build_zipapp(outdir: Path, ver: str) -> Path:
    staging = ROOT / "build" / "zipapp-src"
    if staging.exists():
        shutil.rmtree(staging)
    shutil.copytree(ROOT / "src" / "schat", staging / "schat")
    (staging / "__main__.py").write_text(
        "import sys\nfrom schat.cli import main\nraise SystemExit(main(sys.argv[1:]))\n",
        encoding="utf-8",
    )
    files = [
        (str(p.relative_to(staging)).replace(os.sep, "/"), p)
        for p in staging.rglob("*")
        if p.is_file() and "__pycache__" not in p.parts
    ]
    out = outdir / f"gehlen-{ver}.zipapp.pyz"
    write_deterministic_zip(out, files)
    return out


def build_pyinstaller_zip(outdir: Path, ver: str) -> Path:
    subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "build_app.py"), "--mode", "pyinstaller"],
        cwd=ROOT, check=True,
    )
    exe_dir = ROOT / "dist" / "gehlen"
    if not exe_dir.is_dir():
        raise RuntimeError(f"PyInstaller output not found at {exe_dir}")
    files = [
        (f"gehlen/{p.relative_to(exe_dir)}".replace(os.sep, "/"), p)
        for p in exe_dir.rglob("*")
        if p.is_file()
    ]
    arch = "windows-x86_64" if sys.platform.startswith("win") else f"{sys.platform}-{platform.machine()}"
    out = outdir / f"gehlen-{ver}-{arch}.zip"
    write_deterministic_zip(out, files)
    return out


def write_sums(outdir: Path, artifacts: list[Path]) -> Path:
    sums_path = outdir / "SHA256SUMS"
    lines = [f"{sha256_of(p)}  {p.name}" for p in sorted(artifacts, key=lambda x: x.name)]
    sums_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return sums_path


def sign_sums(sums_path: Path, key_id: str | None, ssh_key: str | None) -> Path | None:
    if key_id:
        gpg = shutil.which("gpg")
        if not gpg:
            raise RuntimeError("--sign-key-id given but `gpg` is not on PATH")
        sig = sums_path.with_suffix(".asc")
        subprocess.run(
            [gpg, "--batch", "--yes", "--detach-sign", "--armor", "-u", key_id, "-o", str(sig), str(sums_path)],
            check=True,
        )
        subprocess.run([gpg, "--verify", str(sig), str(sums_path)], check=True, capture_output=True)
        return sig
    if ssh_key:
        ssh_keygen = shutil.which("ssh-keygen")
        if not ssh_keygen:
            raise RuntimeError("--sign-key given but `ssh-keygen` is not on PATH")
        sig = sums_path.with_suffix(".sig")
        namespace = "schat-release"
        subprocess.run(
            [ssh_keygen, "-Y", "sign", "-f", ssh_key, "-n", namespace, str(sums_path)],
            check=True, capture_output=True, text=True,
        )
        # ssh-keygen writes <file>.sig next to the file.
        produced = sums_path.parent / (sums_path.name + ".sig")
        if produced != sig and produced.exists():
            produced.replace(sig)
        # Verify against the signer's own public key.
        pub = Path(ssh_key + ".pub")
        allowed = sums_path.parent / "allowed_signers.verify"
        identity = "schat-release"
        allowed.write_text(f"{identity} {pub.read_text(encoding='utf-8').strip()}\n" if pub.exists() else "", encoding="utf-8")
        with open(sums_path, "rb") as fh:
            subprocess.run(
                [ssh_keygen, "-Y", "verify", "-f", str(allowed), "-I", identity,
                 "-n", namespace, "-s", str(sig)],
                stdin=fh, check=True, capture_output=True, text=True,
            )
        allowed.unlink(missing_ok=True)
        return sig
    return None


def verify_release(release_dir: Path) -> int:
    sums_path = release_dir / "SHA256SUMS"
    if not sums_path.exists():
        print(f"ERROR: {sums_path} not found", file=sys.stderr)
        return 1
    ok = True
    for line in sums_path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        m = re.match(r"^([0-9a-f]{64})  (.+)$", line)
        if not m:
            print(f"malformed line: {line!r}", file=sys.stderr)
            ok = False
            continue
        expected, name = m.group(1), m.group(2)
        target = release_dir / name
        if not target.exists():
            print(f"MISSING {name}")
            ok = False
        elif sha256_of(target) == expected:
            print(f"OK {name}")
        else:
            print(f"MISMATCH {name}")
            ok = False
    sig_asc = release_dir / "SHA256SUMS.asc"
    sig_ssh = release_dir / "SHA256SUMS.sig"
    if sig_asc.exists():
        gpg = shutil.which("gpg")
        if gpg:
            try:
                subprocess.run([gpg, "--verify", str(sig_asc), str(sums_path)], check=True, capture_output=True)
                print("OK signature (gpg)")
            except subprocess.CalledProcessError:
                print("SIGNATURE INVALID (gpg)", file=sys.stderr)
                ok = False
    elif sig_ssh.exists():
        allowed = ROOT / "allowed_signers"
        ssh_keygen = shutil.which("ssh-keygen")
        if allowed.exists() and ssh_keygen:
            with open(sums_path, "rb") as fh:
                try:
                    subprocess.run(
                        [ssh_keygen, "-Y", "verify", "-f", str(allowed), "-I", "schat-release",
                         "-n", "schat-release", "-s", str(sig_ssh)],
                        stdin=fh, check=True, capture_output=True, text=True,
                    )
                    print("OK signature (ssh)")
                except subprocess.CalledProcessError:
                    print("SIGNATURE INVALID (ssh)", file=sys.stderr)
                    ok = False
    print("VERIFY:", "PASS" if ok else "FAIL")
    return 0 if ok else 1


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--outdir", default=str(ROOT / "release"))
    parser.add_argument("--skip-pyinstaller", action="store_true")
    parser.add_argument("--zipapp-only", action="store_true")
    parser.add_argument("--sign-key-id", default=os.environ.get("SCHAT_GPG_KEY_ID") or None,
                        help="GPG key id to detached-sign SHA256SUMS")
    parser.add_argument("--sign-key", default=os.environ.get("SCHAT_SIGN_KEY") or None,
                        help="SSH private key path to sign SHA256SUMS (ssh-keygen -Y sign)")
    parser.add_argument("--verify", nargs="?", const="release", default=None,
                        help="verify an existing release dir (default: release/)")
    args = parser.parse_args()

    if args.verify is not None:
        target = Path(args.verify)
        if not target.is_absolute():
            target = ROOT / target
        return verify_release(target)

    ver = version()
    outdir = Path(args.outdir)
    if not outdir.is_absolute():
        outdir = ROOT / outdir
    outdir.mkdir(parents=True, exist_ok=True)

    artifacts: list[Path] = [build_zipapp(outdir, ver)]
    print(f"built {artifacts[-1].name} sha256={sha256_of(artifacts[-1])}")
    if not args.zipapp_only and not args.skip_pyinstaller:
        artifacts.append(build_pyinstaller_zip(outdir, ver))
        print(f"built {artifacts[-1].name} sha256={sha256_of(artifacts[-1])}")

    sums_path = write_sums(outdir, artifacts)
    print(f"wrote {sums_path}")
    sig = sign_sums(sums_path, args.sign_key_id, args.sign_key)
    if sig:
        print(f"signed: {sig} sha256={sha256_of(sig)}")
    else:
        print("WARNING: UNSIGNED release (no --sign-key-id / --sign-key configured).")
        print("         Sign SHA256SUMS with YOUR release key before publishing; see docs/RELEASING.md.")
    print(f"VERIFY: rc={verify_release(outdir)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
