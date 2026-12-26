"""OS-backed key storage + external monotonic counter tests.

Prove that even after rolling back *everything on disk* (token directory
plus sibling anchor and key files), token load is rejected because the
monotonic maxima live in an external counter (pluggable in-memory counter
here, Windows registry in the platform test) that file restores cannot
rewind.  Also covers DPAPI sealing of the master key on Windows.
"""

import shutil
import sys
import tempfile
import unittest
from pathlib import Path

from schat.ceremony import CeremonyParams, run_ceremony_pair_in_memory
import os
from unittest import mock

from schat.counter import FileCounter, InMemoryCounter, RegistryCounter, counter_namespace, default_counter
from schat.dpapi import dpapi_available, protect_bytes, unprotect_bytes
from schat.errors import RollbackDetectedError, SchatError
from schat.protocol import decrypt_payload, encrypt_payload
from schat.token import Token

PARAMS = CeremonyParams(block_size=64, msg_blocks=64, renewals=1)
WIN = sys.platform.startswith("win")


def _siblings(token_dir: Path) -> tuple[Path, Path]:
    return (
        token_dir.parent / (token_dir.name + ".schatkey"),
        token_dir.parent / (token_dir.name + ".anchor.json"),
    )


def _snapshot_all(token_dir: Path, dest: Path) -> tuple[bytes, bytes]:
    shutil.copytree(token_dir, dest)
    key_path, anchor_path = _siblings(token_dir)
    return key_path.read_bytes(), anchor_path.read_bytes()


def _restore_all(token_dir: Path, snapshot: Path, key_bytes: bytes, anchor_bytes: bytes) -> None:
    key_path, anchor_path = _siblings(token_dir)
    shutil.rmtree(token_dir)
    shutil.copytree(snapshot, token_dir)
    key_path.write_bytes(key_bytes)
    anchor_path.write_bytes(anchor_bytes)


class DpapiTest(unittest.TestCase):
    @unittest.skipUnless(WIN and dpapi_available(), "DPAPI requires Windows")
    def test_roundtrip_and_tamper(self):
        secret = bytes(range(32))
        blob = protect_bytes(secret)
        self.assertGreater(len(blob), 32)
        self.assertEqual(unprotect_bytes(blob), secret)
        with self.assertRaises(SchatError):
            unprotect_bytes(b"not a dpapi blob at all")

    @unittest.skipUnless(WIN and dpapi_available(), "DPAPI requires Windows")
    def test_master_key_file_is_sealed(self):
        with tempfile.TemporaryDirectory() as tmp:
            token = Token.create(Path(tmp) / "tok", "Sealed")
            key_path, _anchor = _siblings(Path(tmp) / "tok")
            raw = key_path.read_bytes()
            self.assertGreater(len(raw), 32)  # DPAPI blob, not the raw key
            self.assertEqual(unprotect_bytes(raw), token._master_key)  # noqa: SLF001


class PluggableCounterTest(unittest.TestCase):
    def test_inmemory_counter_is_monotonic(self):
        counter = InMemoryCounter()
        counter.advance("pool", 3, "h3", "fp")
        counter.advance("pool", 3, "h3", "fp")  # same value is fine
        self.assertEqual(counter.get("pool"), 3)
        with self.assertRaises(RollbackDetectedError):
            counter.advance("pool", 2, "h2", "fp")

    def test_full_file_rollback_rejected_by_external_counter(self):
        with tempfile.TemporaryDirectory() as ta, tempfile.TemporaryDirectory() as tb:
            shared = InMemoryCounter()  # stands in for a hardware counter
            alice_dir = Path(ta) / "alice"
            bob_dir = Path(tb) / "bob"
            alice = Token.create(alice_dir, "Alice", counter=shared)
            bob = Token.create(bob_dir, "Bob")
            run_ceremony_pair_in_memory(alice, bob, params=PARAMS)

            snapshot = Path(ta) / "snapshot"
            key_bytes, anchor_bytes = _snapshot_all(alice_dir, snapshot)
            for i in range(2):
                env = encrypt_payload(alice, bob.device_id, f"msg {i}".encode())
                decrypt_payload(bob, env)

            # Roll back EVERY file the token owns: dir + .schatkey + anchor.
            _restore_all(alice_dir, snapshot, key_bytes, anchor_bytes)

            # The external counter was not part of the restore: rejected.
            with self.assertRaises(RollbackDetectedError):
                Token(alice_dir, counter=shared)


class FileCounterTest(unittest.TestCase):
    """POSIX counter logic (exercised on every platform; default on Linux)."""

    KEY = b"k" * 32

    def test_persists_and_is_monotonic(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "counter.json"
            counter = FileCounter("ns1", self.KEY, path)
            counter.advance("pool", 5, "head5", "fp")
            self.assertEqual(counter.get("pool"), 5)
            reloaded = FileCounter("ns1", self.KEY, path)
            self.assertEqual(reloaded.get("pool"), 5)
            with self.assertRaises(RollbackDetectedError):
                reloaded.advance("pool", 4, "head4", "fp")

    def test_tamper_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "counter.json"
            counter = FileCounter("ns1", self.KEY, path)
            counter.advance("pool", 5, "head5", "fp")
            data = path.read_text(encoding="utf-8").replace('"cursor": 5', '"cursor": 0')
            path.write_text(data, encoding="utf-8")
            with self.assertRaises(RollbackDetectedError):
                FileCounter("ns1", self.KEY, path)

    def test_default_counter_on_linux_is_file_counter(self):
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(sys, "platform", "linux"), mock.patch.dict(
                os.environ, {"XDG_DATA_HOME": tmp}
            ):
                counter = default_counter("device-abc", self.KEY)
            self.assertIsInstance(counter, FileCounter)
            self.assertTrue(str(counter.path).startswith(tmp))

    def test_default_counter_propagates_tamper(self):
        # A MAC-tampered counter file must refuse, not fall back to
        # NullCounter and silently disable the anti-rollback check.
        with tempfile.TemporaryDirectory() as tmp:
            ns = counter_namespace("device-abc")
            path = Path(tmp) / "schat" / "counters" / f"{ns}.json"
            path.parent.mkdir(parents=True)
            counter = FileCounter(ns, self.KEY, path)
            counter.advance("pool", 5, "head5", "fp")
            path.write_text(
                path.read_text(encoding="utf-8").replace('"cursor": 5', '"cursor": 0'),
                encoding="utf-8",
            )
            with mock.patch.object(sys, "platform", "linux"), mock.patch.dict(
                os.environ, {"XDG_DATA_HOME": tmp}
            ):
                with self.assertRaises(RollbackDetectedError):
                    default_counter("device-abc", self.KEY)


@unittest.skipUnless(WIN, "registry counter requires Windows")
class RegistryCounterTest(unittest.TestCase):
    def test_full_file_rollback_rejected_by_registry_counter(self):
        with tempfile.TemporaryDirectory() as ta, tempfile.TemporaryDirectory() as tb:
            alice_dir = Path(ta) / "alice"
            bob_dir = Path(tb) / "bob"
            alice = Token.create(alice_dir, "Alice")  # auto: registry counter
            bob = Token.create(bob_dir, "Bob")
            cleanup = [
                RegistryCounter(counter_namespace(alice.device_id), alice._master_key),  # noqa: SLF001
                RegistryCounter(counter_namespace(bob.device_id), bob._master_key),  # noqa: SLF001
            ]
            try:
                run_ceremony_pair_in_memory(alice, bob, params=PARAMS)
                snapshot = Path(ta) / "snapshot"
                key_bytes, anchor_bytes = _snapshot_all(alice_dir, snapshot)
                for i in range(2):
                    env = encrypt_payload(alice, bob.device_id, f"msg {i}".encode())
                    decrypt_payload(bob, env)

                _restore_all(alice_dir, snapshot, key_bytes, anchor_bytes)

                # Default (auto) counter on Windows = registry: rejected at load.
                with self.assertRaises(RollbackDetectedError):
                    Token(alice_dir)
            finally:
                alice.close_counter()
                bob.close_counter()
                for counter in cleanup:
                    counter.close()
                    try:
                        counter.delete()
                    except Exception:
                        pass


if __name__ == "__main__":
    unittest.main()
