"""Real end-to-end test over Tor with two hidden services.

What this proves (and nothing here is faked):
  * a real tor binary (bundled by scripts/fetch_tor.py or found on PATH)
    bootstraps the Tor network,
  * publishes two v3 hidden services,
  * two schat application instances (CLI processes) run ceremonies,
  * text and a file are exchanged *solely* over .onion addresses through
    those hidden services (peer addresses in both registries are .onion),
  * the receiver's node decrypts with OTP pools and reassembles the file
    byte-for-byte.

Usage:
    python scripts/fetch_tor.py          # once, bundles tor under tools/tor
    python scripts/onion_e2e.py [--keep] [--tor-timeout 300]

Exit code 0 and a final "ONION E2E: PASS" line mean every step succeeded.
Logs from both tor daemons and both schat nodes are kept in the workdir
(printed path) and their tails are shown on failure.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from schat.token import Token  # noqa: E402
from schat.tor_manager import TorConfig, check_socks_listening, find_tor_executable, read_onion_address  # noqa: E402
from schat.transport import validate_onion_address  # noqa: E402

SAS_RE = re.compile(r"SAS code on this token:\s*(\d{4}) (\d{4})")


def log(msg: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def env_with_src() -> dict:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT / "src") + os.pathsep + env.get("PYTHONPATH", "")
    return env


def run_cli(args: list[str], *, timeout: float = 300, retries: int = 1, desc: str = "") -> subprocess.CompletedProcess:
    last = None
    for attempt in range(1, retries + 1):
        last = subprocess.run(
            [sys.executable, "-m", "schat.cli", *args],
            capture_output=True, text=True, timeout=timeout, env=env_with_src(), cwd=ROOT,
        )
        if last.returncode == 0:
            if desc:
                log(f"{desc}: ok (attempt {attempt})")
            return last
        log(f"{desc or 'cli'}: attempt {attempt} failed rc={last.returncode}\n{(last.stdout or '')[-500:]}\n{(last.stderr or '')[-500:]}")
        time.sleep(5)
    raise RuntimeError(f"command failed after {retries} attempts: schat {' '.join(args)}")


class ProcReader:
    def __init__(self, proc):
        self.lines: list[str] = []
        self._t = threading.Thread(target=self._run, args=(proc,), daemon=True)
        self._t.start()

    def _run(self, proc):
        try:
            for line in proc.stdout:
                self.lines.append(line.rstrip("\n"))
        except ValueError:
            pass

    def sas(self):
        for line in self.lines:
            m = SAS_RE.search(line)
            if m:
                return m.group(1) + m.group(2)
        return None


def ceremony(work: Path) -> None:
    log("running key ceremony (two CLI instances, SAS compared)")
    port = free_port()
    host = subprocess.Popen(
        [sys.executable, "-m", "schat.cli", "ceremony-host", "--dir", str(work / "alice"),
         "--port", str(port), "--block-size", "4096", "--blocks", "32", "--renewals", "1"],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        text=True, env=env_with_src(), cwd=ROOT,
    )
    guest = subprocess.Popen(
        [sys.executable, "-m", "schat.cli", "ceremony-guest", "--dir", str(work / "bob"),
         "--host", "127.0.0.1", "--port", str(port)],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        text=True, env=env_with_src(), cwd=ROOT,
    )
    readers = [ProcReader(host), ProcReader(guest)]
    codes = [None, None]
    deadline = time.time() + 120
    while time.time() < deadline:
        codes = [readers[0].sas(), readers[1].sas()]
        if all(codes):
            break
        time.sleep(0.2)
    if not all(codes):
        host.kill(); guest.kill()
        raise RuntimeError(f"SAS never appeared:\nhost={readers[0].lines}\nguest={readers[1].lines}")
    if codes[0] != codes[1]:
        host.kill(); guest.kill()
        raise RuntimeError(f"SAS mismatch: {codes}")
    log(f"SAS match: {codes[0]}")
    host.stdin.write(codes[1] + "\n"); host.stdin.flush(); host.stdin.close()
    guest.stdin.write(codes[0] + "\n"); guest.stdin.flush(); guest.stdin.close()
    for name, proc in (("host", host), ("guest", guest)):
        rc = proc.wait(timeout=120)
        if rc != 0:
            raise RuntimeError(f"ceremony {name} exited {rc}")
    log("ceremony complete")


def wait_tcp_listening(addr: str, timeout: float = 60) -> None:
    host, port = addr.rsplit(":", 1)
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection((host, int(port)), timeout=2):
                return
        except OSError:
            time.sleep(0.5)
    raise RuntimeError(f"nothing listening at {addr}")


def tail(path: Path, n: int = 30) -> str:
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        return "\n".join(lines[-n:])
    except OSError:
        return "<no log>"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workdir", default=None)
    parser.add_argument("--tor-exe", default=None)
    parser.add_argument("--tor-timeout", type=float, default=300)
    parser.add_argument("--keep", action="store_true", help="keep workdir and processes' logs (processes still stopped)")
    args = parser.parse_args()

    tor_exe = args.tor_exe or find_tor_executable()
    if not tor_exe:
        print("ERROR: no tor binary found. Run: python scripts/fetch_tor.py", file=sys.stderr)
        return 2
    version = subprocess.run([tor_exe, "--version"], capture_output=True, text=True, timeout=60)
    log(f"tor binary: {tor_exe} :: {(version.stdout or version.stderr).strip().splitlines()[0]}")

    work = Path(args.workdir) if args.workdir else Path(tempfile.mkdtemp(prefix="schat-onion-e2e-"))
    work.mkdir(parents=True, exist_ok=True)
    log(f"workdir: {work}")

    procs: list[subprocess.Popen] = []
    tor_logs: dict[str, Path] = {}
    try:
        # --- tokens + ceremony -------------------------------------------
        run_cli(["init", "--dir", str(work / "alice"), "--name", "Alice"], desc="init alice")
        run_cli(["init", "--dir", str(work / "bob"), "--name", "Bob"], desc="init bob")
        ceremony(work)

        # --- two tor daemons with hidden services -------------------------
        socks_a, socks_b = free_port(), free_port()
        serve_a, serve_b = f"127.0.0.1:{free_port()}", f"127.0.0.1:{free_port()}"
        onions: dict[str, str] = {}
        tor_procs: dict[str, subprocess.Popen] = {}
        for name, socks_port, serve_addr in (("alice", socks_a, serve_a), ("bob", socks_b, serve_b)):
            cfg = TorConfig(
                data_dir=str(work / f"tor-{name}-data"),
                hidden_service_dir=str(work / f"tor-{name}-hidden"),
                socks_port=socks_port,
                hidden_port=7777,
                target_host="127.0.0.1",
                target_port=int(serve_addr.rsplit(":", 1)[1]),
            )
            torrc = cfg.write_torrc(work / f"torrc-{name}")
            log_path = work / f"tor-{name}.log"
            tor_logs[name] = log_path
            log(f"starting tor[{name}] socks=127.0.0.1:{socks_port} hidden-> {serve_addr}")
            with open(log_path, "w", encoding="utf-8") as lf:
                proc = subprocess.Popen([tor_exe, "-f", str(torrc)], stdout=lf, stderr=subprocess.STDOUT, cwd=work)
            tor_procs[name] = proc
            procs.append(proc)

        deadline = time.time() + args.tor_timeout
        while time.time() < deadline and len(onions) < 2:
            for name, cfg_dir in (("alice", work / "tor-alice-hidden"), ("bob", work / "tor-bob-hidden")):
                if name not in onions:
                    addr = read_onion_address(cfg_dir)
                    if addr:
                        onions[name] = addr
                        log(f"onion[{name}] published: {addr}")
            if len(onions) < 2:
                time.sleep(2)
        if len(onions) < 2:
            for name, proc in tor_procs.items():
                log(f"--- tor[{name}] log tail (rc={proc.poll()}) ---\n{tail(tor_logs[name])}")
            raise RuntimeError("hidden services did not publish in time (check tor logs above; direct guards may be blocked - bridges needed)")
        assert validate_onion_address(onions["alice"]) and validate_onion_address(onions["bob"])

        socks_addrs = {"alice": f"127.0.0.1:{socks_a}", "bob": f"127.0.0.1:{socks_b}"}
        for name, addr in socks_addrs.items():
            if not check_socks_listening(addr, timeout=5):
                raise RuntimeError(f"socks not listening for {name} at {addr}")

        # Give descriptors a moment to propagate, then wire peer addresses
        # (values are .onion ONLY - this is the point of the test).
        time.sleep(5)
        alice = Token(work / "alice")
        bob = Token(work / "bob")
        alice.set_peer_address(bob.device_id, f"{onions['bob']}:7777")
        bob.set_peer_address(alice.device_id, f"{onions['alice']}:7777")
        log(f"alice registry: bob -> {onions['bob']}:7777")
        log(f"bob   registry: alice -> {onions['alice']}:7777")

        # --- schat nodes ---------------------------------------------------
        node_procs: dict[str, subprocess.Popen] = {}
        for name, serve_addr in (("alice", serve_a), ("bob", serve_b)):
            log_path = work / f"node-{name}.log"
            with open(log_path, "w", encoding="utf-8") as lf:
                proc = subprocess.Popen(
                    [sys.executable, "-m", "schat.cli", "serve", "--dir", str(work / name), "--listen", serve_addr],
                    stdout=lf, stderr=subprocess.STDOUT, env=env_with_src(), cwd=ROOT,
                )
            node_procs[name] = proc
            procs.append(proc)
            wait_tcp_listening(serve_addr, timeout=60)
            log(f"node[{name}] listening at {serve_addr}")

        # --- exchange over .onion only --------------------------------------
        marker = f"onion-e2e-{int(time.time())}"
        run_cli(
            ["send", "--dir", str(work / "alice"), "--peer", "Bob",
             "--message", f"hello over onion {marker}", "--socks", socks_addrs["alice"]],
            timeout=240, retries=3, desc="send text alice->bob via .onion",
        )

        payload = (b"schat onion e2e payload\n" + bytes(range(256)) * 20)[:5000]
        src_file = work / "payload.bin"
        src_file.write_bytes(payload)
        expected_sha = hashlib.sha256(payload).hexdigest()
        run_cli(
            ["send-file", "--dir", str(work / "alice"), "--peer", "Bob",
             "--path", str(src_file), "--socks", socks_addrs["alice"]],
            timeout=600, retries=2, desc="send file alice->bob via .onion",
        )

        # --- verify on bob ---------------------------------------------------
        bob_after = Token(work / "bob")
        texts = [r.get("text", "") for r in bob_after.list_inbox()]
        log(f"bob inbox texts: {texts}")
        if not any(marker in t for t in texts):
            raise RuntimeError(f"text with marker {marker} not found in bob inbox: {texts}")
        downloads = sorted(bob_after.downloads_dir.glob("*_payload.bin"))
        if not downloads:
            raise RuntimeError("no downloaded payload.bin in bob downloads/")
        got_sha = hashlib.sha256(downloads[-1].read_bytes()).hexdigest()
        log(f"file sha256 expected={expected_sha}")
        log(f"file sha256 received={got_sha} path={downloads[-1]}")
        if got_sha != expected_sha:
            raise RuntimeError("file content mismatch after .onion transfer")

        # Reply path as well (bob -> alice over alice's onion).
        run_cli(
            ["send", "--dir", str(work / "bob"), "--peer", "Alice",
             "--message", f"reply over onion {marker}", "--socks", socks_addrs["bob"]],
            timeout=240, retries=3, desc="send reply bob->alice via .onion",
        )
        alice_after = Token(work / "alice")
        alice_texts = [r.get("text", "") for r in alice_after.list_inbox()]
        log(f"alice inbox texts: {alice_texts}")
        if not any(f"reply over onion {marker}" in t for t in alice_texts):
            raise RuntimeError("reply not found in alice inbox")

        log("=" * 60)
        log(f"ONION E2E: PASS")
        log(f"alice onion: {onions['alice']}")
        log(f"bob   onion: {onions['bob']}")
        log(f"text marker: {marker}")
        log(f"file sha256: {expected_sha}")
        log(f"workdir: {work}")
        return 0
    except Exception as exc:
        log(f"ONION E2E: FAIL: {exc}")
        for label, path in tor_logs.items():
            log(f"--- tor[{label}] tail ---\n{tail(path)}")
        for name in ("alice", "bob"):
            log(f"--- node[{name}] tail ---\n{tail(work / f'node-{name}.log')}")
        log(f"workdir: {work}")
        return 1
    finally:
        for proc in reversed(procs):
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    proc.kill()


if __name__ == "__main__":
    raise SystemExit(main())
