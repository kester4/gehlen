"""CLI integration: a real two-process ceremony over TCP with SAS entry."""

import os
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

from schat.token import Token

REPO_ROOT = Path(__file__).resolve().parent.parent
SAS_RE = re.compile(r"SAS code on this token:\s*(\d{4}) (\d{4})")


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class _ProcReader:
    def __init__(self, proc):
        self.lines: list[str] = []
        self._thread = threading.Thread(target=self._run, args=(proc,), daemon=True)
        self._thread.start()

    def _run(self, proc):
        try:
            for line in proc.stdout:
                self.lines.append(line.rstrip("\n"))
        except ValueError:  # stdout closed during teardown
            pass

    def sas_code(self):
        for line in self.lines:
            m = SAS_RE.search(line)
            if m:
                return m.group(1) + m.group(2)
        return None


class TestCliCeremony(unittest.TestCase):
    def test_two_process_tcp_ceremony(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        alice_dir = Path(tmp.name) / "alice"
        bob_dir = Path(tmp.name) / "bob"
        Token.create(alice_dir, "Alice")
        Token.create(bob_dir, "Bob")

        env = dict(os.environ)
        env["PYTHONPATH"] = str(REPO_ROOT / "src")
        port = _free_port()

        common = [sys.executable, "-m", "schat.cli"]
        host = subprocess.Popen(
            common
            + [
                "ceremony-host", "--dir", str(alice_dir),
                "--port", str(port),
                "--block-size", "64", "--blocks", "16", "--renewals", "1",
            ],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, text=True, env=env,
        )
        guest = subprocess.Popen(
            common
            + [
                "ceremony-guest", "--dir", str(bob_dir),
                "--host", "127.0.0.1", "--port", str(port),
            ],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, text=True, env=env,
        )
        self.addCleanup(lambda: host.poll() is None and host.kill())
        self.addCleanup(lambda: guest.poll() is None and guest.kill())

        readers = [_ProcReader(host), _ProcReader(guest)]
        codes = [None, None]
        deadline = time.time() + 60
        while time.time() < deadline:
            codes = [readers[0].sas_code(), readers[1].sas_code()]
            if all(codes):
                break
            time.sleep(0.1)
        self.assertIsNotNone(codes[0], f"host never showed SAS: {readers[0].lines}")
        self.assertIsNotNone(codes[1], f"guest never showed SAS: {readers[1].lines}")
        self.assertEqual(codes[0], codes[1])

        # Each side types the code displayed by the other token.
        host.stdin.write(codes[1] + "\n")
        host.stdin.flush()
        guest.stdin.write(codes[0] + "\n")
        guest.stdin.flush()
        host.stdin.close()
        guest.stdin.close()

        self.assertEqual(host.wait(timeout=60), 0, "\n".join(readers[0].lines))
        self.assertEqual(guest.wait(timeout=60), 0, "\n".join(readers[1].lines))
        host.stdout.close()
        guest.stdout.close()

        alice = Token(alice_dir)
        bob = Token(bob_dir)
        self.assertIn(bob.device_id, alice.peers)
        self.assertIn(alice.device_id, bob.peers)
        a_out = alice.pools[alice.peers[bob.device_id]["out_msg_pool_id"]]
        b_in = bob.pools[bob.peers[alice.device_id]["in_msg_pool_id"]]
        self.assertEqual(bytes(a_out._data), bytes(b_in._data))


if __name__ == "__main__":
    unittest.main()
