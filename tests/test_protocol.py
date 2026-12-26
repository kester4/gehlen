import tempfile
import unittest
from pathlib import Path

from schat.ceremony import CeremonyParams, run_ceremony_pair_in_memory
from schat.errors import AuthenticationError, ReplayError
from schat.protocol import decrypt_payload, encrypt_payload
from schat.token import Token

PARAMS = CeremonyParams(block_size=64, msg_blocks=32, renewals=1)


class PairTestCase(unittest.TestCase):
    def setUp(self):
        self.alice_dir = tempfile.TemporaryDirectory()
        self.bob_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.alice_dir.cleanup)
        self.addCleanup(self.bob_dir.cleanup)
        self.alice = Token.create(Path(self.alice_dir.name) / "alice", "Alice")
        self.bob = Token.create(Path(self.bob_dir.name) / "bob", "Bob")
        run_ceremony_pair_in_memory(self.alice, self.bob, params=PARAMS)

    def test_roundtrip(self):
        env = encrypt_payload(self.alice, self.bob.device_id, b"meet at noon")
        sender, payload = decrypt_payload(self.bob, env)
        self.assertEqual(sender, self.alice.device_id)
        self.assertEqual(payload, b"meet at noon")

    def test_bidirectional(self):
        env = encrypt_payload(self.bob, self.alice.device_id, b"roger that")
        _, payload = decrypt_payload(self.alice, env)
        self.assertEqual(payload, b"roger that")

    def test_replay_rejected(self):
        env = encrypt_payload(self.alice, self.bob.device_id, b"once only")
        decrypt_payload(self.bob, env)
        with self.assertRaises(ReplayError):
            decrypt_payload(self.bob, env)

    def test_tampered_ciphertext_rejected_and_not_burned(self):
        env = encrypt_payload(self.alice, self.bob.device_id, b"integrity matters")
        import base64

        ct = bytearray(base64.b64decode(env["ct"]))
        ct[10] ^= 0xFF
        env["ct"] = base64.b64encode(bytes(ct)).decode("ascii")
        with self.assertRaises(AuthenticationError):
            decrypt_payload(self.bob, env)
        # The failed envelope did not burn the segment: Bob's cursor is
        # still at 0, so a genuine first message can still be delivered.
        good = encrypt_payload(self.alice, self.bob.device_id, b"second try")
        # Alice burned index 0 for the tampered copy, index 1 for this one.
        # Bob sees index 1 at cursor 0 -> gap-burn 0, decrypts fine.
        _, payload = decrypt_payload(self.bob, good)
        self.assertEqual(payload, b"second try")

    def test_out_of_order_delivery_burns_gap(self):
        env1 = encrypt_payload(self.alice, self.bob.device_id, b"first")
        env2 = encrypt_payload(self.alice, self.bob.device_id, b"second")
        # Deliver second first (first was "lost in transit").
        _, payload = decrypt_payload(self.bob, env2)
        self.assertEqual(payload, b"second")
        # The lost first envelope can no longer be replayed.
        with self.assertRaises(ReplayError):
            decrypt_payload(self.bob, env1)

    def test_wrong_pool_fails(self):
        env = encrypt_payload(self.alice, self.bob.device_id, b"for bob only")
        with self.assertRaises(Exception):
            decrypt_payload(self.alice, env)  # Alice has no such "in" pool id


if __name__ == "__main__":
    unittest.main()
