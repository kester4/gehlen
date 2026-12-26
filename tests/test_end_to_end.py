"""Integration tests: real TCP nodes, group fan-out, and pool renewal."""

import tempfile
import unittest
from pathlib import Path

from schat.ceremony import CeremonyParams, run_ceremony_pair_in_memory
from schat.node import send_group_text, send_text_to_peer, serve_in_thread
from schat.renewal import renew_with_peer
from schat.token import Token

PARAMS = CeremonyParams(block_size=64, msg_blocks=64, renewals=2)


class NodeTestCase(unittest.TestCase):
    def setUp(self):
        self._tmpdir_objs = []
        self._servers = []

    def tearDown(self):
        for server in self._servers:
            server.shutdown()
            server.server_close()
        for d in self._tmpdir_objs:
            d.cleanup()

    def make_token(self, name: str) -> Token:
        tmp = tempfile.TemporaryDirectory()
        self._tmpdir_objs.append(tmp)
        return Token.create(Path(tmp.name) / name.lower(), name)

    def start_node(self, token: Token) -> str:
        server, address = serve_in_thread(token, "127.0.0.1:0")
        self._servers.append(server)
        return address

    def link(self, a: Token, b: Token, *, a_sees_b_at: str | None = None):
        run_ceremony_pair_in_memory(a, b, params=PARAMS)
        if a_sees_b_at:
            a.set_peer_address(b.device_id, a_sees_b_at)


class TestGroupChat(NodeTestCase):
    def test_group_message_reaches_each_member_decrypted(self):
        alice = self.make_token("Alice")
        bob = self.make_token("Bob")
        carol = self.make_token("Carol")

        bob_addr = self.start_node(bob)
        carol_addr = self.start_node(carol)
        self.link(alice, bob, a_sees_b_at=bob_addr)
        self.link(alice, carol, a_sees_b_at=carol_addr)

        results = send_group_text(alice, "hello group!")
        self.assertEqual(set(results), {bob.device_id, carol.device_id})

        bob_texts = [r.get("text") for r in bob.list_inbox()]
        carol_texts = [r.get("text") for r in carol.list_inbox()]
        self.assertIn("hello group!", bob_texts)
        self.assertIn("hello group!", carol_texts)

        # Replies travel the reverse directional pools (via Alice's node).
        alice_addr = self.start_node(alice)
        bob.set_peer_address(alice.device_id, alice_addr)
        send_text_to_peer(bob, alice.device_id, "hi alice")
        self.assertIn("hi alice", [r.get("text") for r in alice.list_inbox()])


class TestRenewal(NodeTestCase):
    def test_renewal_replaces_msg_pools_and_chat_continues(self):
        alice = self.make_token("Alice")
        bob = self.make_token("Bob")
        bob_addr = self.start_node(bob)
        self.link(alice, bob, a_sees_b_at=bob_addr)

        old_out = alice.peers[bob.device_id]["out_msg_pool_id"]
        renew_out_before = alice.pools[alice.peers[bob.device_id]["out_renew_pool_id"]].remaining_blocks

        renew_with_peer(alice, bob.device_id)

        new_out = alice.peers[bob.device_id]["out_msg_pool_id"]
        self.assertNotEqual(new_out, old_out)
        self.assertNotIn(old_out, alice.pools)
        self.assertEqual(alice.peers[bob.device_id]["out_msg_pool_id"], new_out)
        self.assertEqual(bob.peers[alice.device_id]["in_msg_pool_id"], new_out)

        # The reserve pool was spent (partially) by the renewal transfer.
        renew_out_after = alice.pools[alice.peers[bob.device_id]["out_renew_pool_id"]].remaining_blocks
        self.assertLess(renew_out_after, renew_out_before)

        # Fresh pools are byte-identical between the two tokens and usable:
        # DONE already burned segment 0 in the Bob->Alice direction, which
        # is exactly what liveness looks like on both sides.
        a_out = alice.pools[new_out]
        b_in = bob.pools[new_out]
        self.assertEqual(bytes(a_out._data), bytes(b_in._data))

        send_text_to_peer(alice, bob.device_id, "after renewal")
        self.assertIn("after renewal", [r.get("text") for r in bob.list_inbox()])


class TestRenewalReserveSizing(NodeTestCase):
    def test_renewal_at_reserve_threshold(self):
        # block_size=64, msg_blocks=300: the reserve must hold the
        # tag-byte-aware chunk count, or renewal exhausts it mid-transfer.
        alice = self.make_token("Alice")
        bob = self.make_token("Bob")
        bob_addr = self.start_node(bob)
        run_ceremony_pair_in_memory(
            alice, bob,
            params=CeremonyParams(block_size=64, msg_blocks=300, renewals=1),
        )
        alice.set_peer_address(bob.device_id, bob_addr)
        renew_with_peer(alice, bob.device_id)
        send_text_to_peer(alice, bob.device_id, "after reserve-threshold renewal")
        self.assertIn(
            "after reserve-threshold renewal",
            [r.get("text") for r in bob.list_inbox()],
        )


if __name__ == "__main__":
    unittest.main()
