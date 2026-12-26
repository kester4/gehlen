"""Anti-rollback tests: encrypted pools, external anchor, peer witness.

These prove the three layers that stop one-time-pad reuse after a token
directory restore:

1. Pool files are encrypted at rest; a lone directory copy cannot even be
   opened without the sibling master-key file.
2. Restoring only the token directory is detected on load via the external
   anchor (sibling .anchor.json), which was NOT rolled back.
3. Restoring everything (dir + anchor + key) still cannot make the peer
   accept a reused segment: the peer's own cursor rejects it.
4. Tampering with the anchor file fails its MAC.
5. Delivery ACKs carry peer-witnessed checkpoints into the sender's anchor.
"""

import json
import shutil
import tempfile
import unittest
from pathlib import Path

from schat.ceremony import CeremonyParams, run_ceremony_pair_in_memory
from schat.counter import NullCounter
from schat.errors import ReplayError, RollbackDetectedError, SchatError
from schat.node import send_text_to_peer, serve_in_thread
from schat.pool import _ENC_MAGIC
from schat.protocol import decrypt_payload, encrypt_payload
from schat.token import Token

PARAMS = CeremonyParams(block_size=64, msg_blocks=64, renewals=1)


class AntiRollbackTest(unittest.TestCase):
    def setUp(self):
        self._tmps = [tempfile.TemporaryDirectory(), tempfile.TemporaryDirectory()]
        for t in self._tmps:
            self.addCleanup(t.cleanup)
        self.alice_dir = Path(self._tmps[0].name) / "alice"
        self.bob_dir = Path(self._tmps[1].name) / "bob"
        self.alice = Token.create(self.alice_dir, "Alice")
        self.bob = Token.create(self.bob_dir, "Bob")
        run_ceremony_pair_in_memory(self.alice, self.bob, params=PARAMS)

    def _out_pool(self, token, other_id):
        return token.pools[token.peers[other_id]["out_msg_pool_id"]]

    def _restore_dir(self, snapshot: Path, target: Path) -> None:
        shutil.rmtree(target)
        shutil.copytree(snapshot, target)

    def test_pools_encrypted_at_rest_and_dir_alone_unusable(self):
        pool = self._out_pool(self.alice, self.bob.device_id)
        raw = pool.pool_path.read_bytes()
        self.assertTrue(raw.startswith(_ENC_MAGIC))
        # A not-yet-consumed plaintext segment must not appear in the file.
        segment = bytes(pool._data[pool.stride * 5 : pool.stride * 6])
        self.assertNotIn(segment, raw)

        copy_dir = Path(self._tmps[0].name) / "stolen-copy"
        shutil.copytree(self.alice_dir, copy_dir)
        with self.assertRaises(SchatError):
            Token(copy_dir)  # no sibling .schatkey next to the copy

    def test_directory_rollback_detected_by_anchor(self):
        snapshot = Path(self._tmps[0].name) / "snapshot"
        shutil.copytree(self.alice_dir, snapshot)
        for i in range(3):
            env = encrypt_payload(self.alice, self.bob.device_id, f"msg {i}".encode())
            decrypt_payload(self.bob, env)
        # Simulate backup restore of ONLY the token directory.  The sibling
        # .schatkey and .anchor.json (outside the dir) keep current state.
        self._restore_dir(snapshot, self.alice_dir)
        with self.assertRaises(RollbackDetectedError):
            Token(self.alice_dir)

    def test_peer_cursor_rejects_reuse_after_full_rollback(self):
        anchor_path = self.alice_dir.parent / (self.alice_dir.name + ".anchor.json")
        key_path = self.alice_dir.parent / (self.alice_dir.name + ".schatkey")
        snapshot = Path(self._tmps[0].name) / "snapshot"
        shutil.copytree(self.alice_dir, snapshot)
        anchor_bytes = anchor_path.read_bytes()
        key_bytes = key_path.read_bytes()

        env1 = encrypt_payload(self.alice, self.bob.device_id, b"first version")
        decrypt_payload(self.bob, env1)
        bob_in_pool = self.bob.pools[self.bob.peers[self.alice.device_id]["in_msg_pool_id"]]
        self.alice.record_peer_checkpoint(bob_in_pool.checkpoint())

        # Full rollback: directory AND anchor AND key restored.
        self._restore_dir(snapshot, self.alice_dir)
        anchor_path.write_bytes(anchor_bytes)
        key_path.write_bytes(key_bytes)

        # Load with the external OS counter disabled to reproduce the
        # pre-counter world: everything rolled back together, so the file
        # anchor alone cannot tell.  (With the default registry counter
        # this very load is already rejected — see test_os_counter.py.)
        alice2 = Token(self.alice_dir, counter=NullCounter())
        env2 = encrypt_payload(alice2, self.bob.device_id, b"second version, same pad")
        self.assertEqual(env2["index"], env1["index"])  # reuse attempt is real
        with self.assertRaises(ReplayError):
            decrypt_payload(self.bob, env2)

    def test_anchor_tamper_rejected(self):
        env = encrypt_payload(self.alice, self.bob.device_id, b"anchor me")
        decrypt_payload(self.bob, env)
        anchor_path = self.alice_dir.parent / (self.alice_dir.name + ".anchor.json")
        data = json.loads(anchor_path.read_text("utf-8"))
        for entry in data["entries"]["local"].values():
            entry["cursor"] = 0
        anchor_path.write_text(json.dumps(data), encoding="utf-8")  # stale MAC
        with self.assertRaises(RollbackDetectedError):
            Token(self.alice_dir)

    def test_ack_checkpoint_is_recorded_as_witness(self):
        server, bob_addr = serve_in_thread(self.bob, "127.0.0.1:0")
        try:
            self.alice.set_peer_address(self.bob.device_id, bob_addr)
            send_text_to_peer(self.alice, self.bob.device_id, "witness me")
        finally:
            server.shutdown()
            server.server_close()
        out_pool_id = self.alice.peers[self.bob.device_id]["out_msg_pool_id"]
        witness = self.alice.anchor.entries["witness"].get(out_pool_id)
        self.assertIsNotNone(witness)
        self.assertGreaterEqual(witness["cursor"], 1)


if __name__ == "__main__":
    unittest.main()
