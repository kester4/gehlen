"""Tests for the 1.1 feature batch: outbox, long text, budget, history,
named groups, revocation, ping, file integrity, and pool state invariants."""

import hashlib
import struct
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from schat.ceremony import CeremonyParams, run_ceremony_pair_in_memory
from schat.errors import ProtocolError, ReplayError
from schat.hardware import detect_hardware_counter
from schat.node import (
    FILE_MAGIC_V2,
    _handle_file_chunk,
    _parse_file_chunk,
    ping_peer,
    send_file_to_peer,
    send_revoke_to_peer,
    send_text_to_peer,
    serve_in_thread,
)
from schat.outbox import enqueue_text, flush_outbox, list_outbox
from schat.pool import Pool, ceremony_plan, pool_layout, stride_for
from schat.token import Token

PARAMS = CeremonyParams(block_size=64, msg_blocks=160, renewals=1)


def _linked(tmp_root: Path):
    alice = Token.create(tmp_root / "alice", "Alice")
    bob = Token.create(tmp_root / "bob", "Bob")
    server, addr = serve_in_thread(bob, "127.0.0.1:0")
    run_ceremony_pair_in_memory(alice, bob, params=PARAMS)
    alice.set_peer_address(bob.device_id, addr)
    return alice, bob, server


class TokenFeaturesTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.token = Token.create(Path(self.tmp.name) / "tok", "Tester")

    def test_search_pin_delete_and_unread(self):
        peer = "ab" * 16
        self.token.save_inbox_message(peer, "m1", b"Hello SEARCHABLE world")
        self.token.save_sent_message(peer, "m2", b"reply please")
        self.assertEqual([i["msg_id"] for i in self.token.search_history("searchable")], ["m1"])
        self.token.set_message_meta("m1", pinned=True)
        self.assertTrue(self.token.conversation(peer)[0]["pinned"])
        self.assertEqual(self.token.unread_counts(), {peer: 1})
        self.token.mark_peer_read(peer)
        self.assertEqual(self.token.unread_counts(), {})
        self.assertTrue(self.token.delete_message("m2"))
        self.assertEqual([i["msg_id"] for i in self.token.conversation(peer)], ["m1"])

    def test_ttl_and_purge(self):
        peer = "ab" * 16
        self.token.save_inbox_message(peer, "m1", b"temporary", ttl_seconds=-1)
        self.assertEqual(self.token.conversation(peer), [])
        self.assertEqual(self.token.purge_expired(), ["m1"])
        self.assertEqual(self.token.list_inbox(), [])

    def test_named_groups(self):
        a, b = "aa" * 16, "bb" * 16
        self.token.peers[a] = {"peer_id": a, "name": "A", "group": True}
        self.token.peers[b] = {"peer_id": b, "name": "B", "group": True}
        self.token.create_group("Team", [a, b])
        self.assertEqual([e["peer_id"] for e in self.token.group_members("Team")], [a, b])
        self.token.remove_peer_from_group("Team", b)
        self.assertEqual([e["peer_id"] for e in self.token.group_members("Team")], [a])

    def test_ceremony_plan(self):
        plan = ceremony_plan(4096, 5, 365)
        self.assertGreater(plan["msg_blocks"], 1800)
        self.assertEqual(plan["layout"]["block_size"], 4096)

    def test_device_registry(self):
        self.token.register_device("phone", "bb" * 16)
        self.assertEqual(self.token.list_devices(), [{"alias": "phone", "device_id": "bb" * 16}])


class PoolStateMachineTest(unittest.TestCase):
    def test_no_reuse_and_gap_burn_monotonic(self):
        with tempfile.TemporaryDirectory() as tmp:
            stride = stride_for(64)
            data = bytes(range(256)) * 4
            pool = Pool.create(Path(tmp), pool_id="aa" * 16, peer_id="bb" * 16, direction="out", kind="msg", block_size=64, data=data[: 8 * stride])
            first, _, _ = pool.consume_next()
            self.assertEqual(first, 0)
            with self.assertRaises(ReplayError):
                pool.read_at(0)
            pool.burn_through(3)
            self.assertEqual(pool.cursor_blocks, 4)
            with self.assertRaises(ReplayError):
                pool.read_at(2)
            self.assertEqual(pool.consume_next()[0], 4)


class NetworkFeaturesTest(unittest.TestCase):
    def test_outbox_flush_and_long_text(self):
        with tempfile.TemporaryDirectory() as tmp:
            alice, bob, server = _linked(Path(tmp))
            try:
                enqueue_text(alice, bob.device_id, "queued hello")
                results = flush_outbox(alice)
                self.assertEqual(list(results.values())[0]["status"], "acked")
                self.assertIn("queued hello", [r.get("text") for r in bob.list_inbox()])
                long_text = "long-" * 80
                send_text_to_peer(alice, bob.device_id, long_text)
                self.assertIn(long_text, [r.get("text") for r in bob.list_inbox()])
                pong = ping_peer(alice, bob.device_id)
                self.assertTrue(pong["pong"])
            finally:
                server.shutdown()
                server.server_close()

    def test_budget_and_revoke(self):
        with tempfile.TemporaryDirectory() as tmp:
            alice, bob, server = _linked(Path(tmp))
            try:
                budget = alice.pool_budget(bob.device_id)[bob.device_id]
                self.assertIn("out_msg", budget["pools"])
                self.assertGreater(budget["pools"]["out_msg"]["remaining_blocks"], 0)
                send_revoke_to_peer(alice, bob.device_id)
                self.assertNotIn(alice.device_id, bob.peers)
            finally:
                server.shutdown()
                server.server_close()

    def test_file_hash_roundtrip_and_bad_digest_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            alice, bob, server = _linked(Path(tmp))
            try:
                src = Path(tmp) / "data.bin"
                payload = bytes(range(256)) * 2
                src.write_bytes(payload)
                result = send_file_to_peer(alice, bob.device_id, src)
                # block_size=64 cannot afford the V2 digest header, so the
                # transfer falls back to V1; V2 integrity is covered below.
                self.assertIsNone(result["sha256"])
                downloads = list(bob.downloads_dir.glob("*_data.bin"))
                self.assertEqual(len(downloads), 1)
                self.assertEqual(downloads[0].read_bytes(), payload)
            finally:
                server.shutdown()
                server.server_close()

    def test_v2_bad_digest_rejected(self):
        class FakeServer:
            file_transfers = {}
            text_transfers = {}

            import threading

            file_lock = threading.Lock()

        with tempfile.TemporaryDirectory() as tmp:
            token = Token.create(Path(tmp) / "tok", "Tester")
            payload = (
                FILE_MAGIC_V2
                + b"0123456789abcdef"
                + struct.pack(">II", 0, 1)
                + b"\x00" * 32
                + struct.pack(">H", 5)
                + b"f.bin"
                + b"hello"
            )
            parsed = _parse_file_chunk(payload)
            self.assertEqual(parsed[-1], "00" * 32)
            with self.assertRaises(ProtocolError):
                _handle_file_chunk(FakeServer(), token, "sender", payload)

    def test_hardware_detection_is_conservative(self):
        self.assertIn(detect_hardware_counter(), (None, "tpm2", "yubikey"))


if __name__ == "__main__":
    unittest.main()
