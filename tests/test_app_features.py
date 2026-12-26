"""Tests for the 1.0.0 application layer: history, locking, file transfer,
Tor management, and a headless GUI smoke test."""

import base64
import hashlib
import struct
import tempfile
import threading
import unittest
from pathlib import Path

from schat.ceremony import CeremonyParams, run_ceremony_pair_in_memory
from schat.errors import ProtocolError, SchatError
from schat.node import (
    FILE_MAGIC,
    _handle_file_chunk,
    _parse_file_chunk,
    send_file_to_peer,
    serve_in_thread,
)
from schat.token import Token
from schat.tor_manager import TorConfig, find_tor_executable, read_onion_address

PARAMS = CeremonyParams(block_size=64, msg_blocks=160, renewals=1)


def _make_onion(pubkey: bytes) -> str:
    checksum = hashlib.sha3_256(b".onion checksum" + pubkey + b"\x03").digest()[:2]
    return base64.b32encode(pubkey + checksum + b"\x03").decode("ascii").lower() + ".onion"


class TokenHistoryTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.token = Token.create(Path(self.tmp.name) / "tok", "Tester")

    def test_conversation_merges_sent_and_received(self):
        peer = "ab" * 16
        self.token.save_inbox_message(peer, "m1", b"from peer")
        self.token.save_sent_message(peer, "m2", b"from me")
        conv = self.token.conversation(peer)
        self.assertEqual([c["direction"] for c in conv], ["in", "out"])
        self.assertEqual([c["text"] for c in conv], ["from peer", "from me"])

    def test_conversation_filters_other_peers(self):
        self.token.save_inbox_message("cd" * 16, "m1", b"someone else")
        self.assertEqual(self.token.conversation("ab" * 16), [])

    def test_single_writer_lock(self):
        with self.token.locked():
            with self.assertRaises(SchatError):
                with self.token.locked():
                    pass
        # Released on exit: can lock again.
        with self.token.locked():
            pass

    def test_msg_id_path_traversal_rejected(self):
        # msg_id comes from a peer's envelope; "../" must not steer the
        # write out of inbox/ (e.g. onto peers.json in the token root).
        with self.assertRaises(SchatError):
            self.token.save_inbox_message("ab" * 16, "../peers", b"pwned")
        self.assertFalse((Path(self.tmp.name) / "tok" / "peers.json").read_text().count("pwned"))
        with self.assertRaises(SchatError):
            self.token.save_download("ab" * 16, "../../evil", "x.bin", b"pwned")
        self.assertFalse((Path(self.tmp.name) / "evil_x.bin").exists())


class TorManagerTest(unittest.TestCase):
    def test_render_and_write_torrc(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = TorConfig(data_dir=f"{tmp}/data", hidden_service_dir=f"{tmp}/hidden")
            rendered = cfg.render()
            self.assertIn("SocksPort 127.0.0.1:9050", rendered)
            self.assertIn("HiddenServicePort 7777 127.0.0.1:7777", rendered)
            path = cfg.write_torrc(Path(tmp) / "torrc")
            self.assertEqual(path.read_text(encoding="utf-8"), rendered)

    def test_read_onion_hostname(self):
        with tempfile.TemporaryDirectory() as tmp:
            hidden = Path(tmp) / "hidden"
            hidden.mkdir()
            addr = _make_onion(bytes(range(32)))
            (hidden / "hostname").write_text(addr + "\n", encoding="utf-8")
            self.assertEqual(read_onion_address(hidden), addr)

    def test_read_onion_missing_and_invalid(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertIsNone(read_onion_address(tmp))
            Path(tmp, "hostname").write_text("not-an-onion.onion\n", encoding="utf-8")
            with self.assertRaises(SchatError):
                read_onion_address(tmp)

    def test_find_tor_executable_matches_reality(self):
        found = find_tor_executable()
        if found is not None:
            self.assertTrue(Path(found).is_file())


class FileTransferTest(unittest.TestCase):
    def test_file_roundtrip_through_node(self):
        with tempfile.TemporaryDirectory() as ta, tempfile.TemporaryDirectory() as tb:
            alice = Token.create(Path(ta) / "alice", "Alice")
            bob = Token.create(Path(tb) / "bob", "Bob")
            server, bob_addr = serve_in_thread(bob, "127.0.0.1:0")
            try:
                run_ceremony_pair_in_memory(alice, bob, params=PARAMS)
                alice.set_peer_address(bob.device_id, bob_addr)
                payload = bytes(range(256)) * 3 + b"tail"
                src = Path(ta) / "payload.bin"
                src.write_bytes(payload)
                result = send_file_to_peer(alice, bob.device_id, src)
                self.assertGreater(result["chunks"], 5)
                downloads = list(bob.downloads_dir.glob("*_payload.bin"))
                self.assertEqual(len(downloads), 1)
                self.assertEqual(downloads[0].read_bytes(), payload)
                kinds = [r.get("kind") for r in bob.list_inbox()]
                self.assertIn("file", kinds)
            finally:
                server.shutdown()
                server.server_close()


class _FakeFileServer:
    def __init__(self):
        self.file_transfers = {}
        self.file_lock = threading.Lock()


def _chunk(tid=b"0123456789abcdef", index=0, total=2, filename=None, data=b"AAA"):
    payload = FILE_MAGIC + tid + struct.pack(">II", index, total)
    if index == 0:
        name = filename or b"f.bin"
        payload += struct.pack(">H", len(name)) + name
    return payload + data


class FileChunkValidationTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.token = Token.create(Path(self.tmp.name) / "tok", "Tester")

    def test_index_out_of_range_rejected(self):
        with self.assertRaises(ProtocolError):
            _parse_file_chunk(_chunk(index=5, total=2))
        with self.assertRaises(ProtocolError):
            _parse_file_chunk(_chunk(index=0, total=0))
        with self.assertRaises(ProtocolError):
            _parse_file_chunk(b"short")

    def test_non_hex_transfer_id_rejected(self):
        with self.assertRaises(ProtocolError):
            _parse_file_chunk(_chunk(tid=b"zzzzzzzzzzzzzzzz"))

    def test_duplicate_and_total_change_rejected(self):
        server = _FakeFileServer()
        _handle_file_chunk(server, self.token, "sender", _chunk(index=1, total=2))
        with self.assertRaises(ProtocolError):
            _handle_file_chunk(server, self.token, "sender", _chunk(index=1, total=2))
        with self.assertRaises(ProtocolError):
            _handle_file_chunk(server, self.token, "sender", _chunk(index=0, total=3))


class GuiSmokeTest(unittest.TestCase):
    def test_gui_constructs_and_closes(self):
        try:
            import tkinter as tk
        except ImportError as exc:  # pragma: no cover
            self.skipTest(f"tkinter unavailable: {exc}")
        from schat.gui import SchatApp

        with tempfile.TemporaryDirectory() as tmp:
            Token.create(Path(tmp) / "tok", "Gui")
            try:
                root = tk.Tk()
            except tk.TclError as exc:
                self.skipTest(f"no display available: {exc}")
            root.withdraw()
            app = SchatApp(root, token_dir=str(Path(tmp) / "tok"))
            root.update_idletasks()
            self.assertIsNotNone(app.token)
            app.close()


if __name__ == "__main__":
    unittest.main()
