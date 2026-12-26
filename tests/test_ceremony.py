import tempfile
import threading
import unittest
from pathlib import Path

from schat.ceremony import (
    CeremonyParams,
    MemoryChannel,
    run_ceremony,
    run_ceremony_pair_in_memory,
)
from schat.errors import CeremonyAbort
from schat.token import Token

PARAMS = CeremonyParams(block_size=64, msg_blocks=8, renewals=1)


def _tokens(*names):
    dirs = [tempfile.TemporaryDirectory() for _ in names]
    tokens = [Token.create(Path(d.name) / name.lower(), name) for d, name in zip(dirs, names)]
    for d in dirs:
        pass
    return dirs, tokens


class TestCeremony(unittest.TestCase):
    def test_in_memory_ceremony_installs_identical_pools(self):
        dirs, (alice, bob) = _tokens("Alice", "Bob")
        for d in dirs:
            self.addCleanup(d.cleanup)
        run_ceremony_pair_in_memory(alice, bob, params=PARAMS)

        self.assertIn(bob.device_id, alice.peers)
        self.assertIn(alice.device_id, bob.peers)

        # Raw pool bytes must be byte-identical on both tokens.
        for kind in ("msg", "renew"):
            a_out = alice.pools[alice.peers[bob.device_id][f"out_{kind}_pool_id"]]
            b_in = bob.pools[bob.peers[alice.device_id][f"in_{kind}_pool_id"]]
            self.assertEqual(bytes(a_out._data), bytes(b_in._data), kind)
            b_out = bob.pools[bob.peers[alice.device_id][f"out_{kind}_pool_id"]]
            a_in = alice.pools[alice.peers[bob.device_id][f"in_{kind}_pool_id"]]
            self.assertEqual(bytes(b_out._data), bytes(a_in._data), kind)

    def test_sas_mismatch_aborts_and_installs_nothing(self):
        dirs, (alice, bob) = _tokens("Alice", "Bob")
        for d in dirs:
            self.addCleanup(d.cleanup)
        ch_a, ch_b = MemoryChannel.pair()
        errors = {}

        def side(key, channel, token, is_host, confirm):
            try:
                run_ceremony(channel, token, is_host=is_host, confirm=confirm, params=PARAMS if is_host else None)
            except Exception as exc:  # noqa: BLE001 - asserted below
                errors[key] = exc

        threads = [
            threading.Thread(target=side, args=("a", ch_a, alice, True, lambda sas: True), daemon=True),
            threading.Thread(target=side, args=("b", ch_b, bob, False, lambda sas: False), daemon=True),
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=30)
        self.assertEqual(set(errors), {"a", "b"})
        self.assertTrue(all(isinstance(e, CeremonyAbort) for e in errors.values()))
        self.assertEqual(alice.peers, {})
        self.assertEqual(bob.peers, {})
        self.assertEqual(alice.pools, {})
        self.assertEqual(bob.pools, {})

    def test_test_segments_were_burned_by_liveness_proof(self):
        dirs, (alice, bob) = _tokens("Alice", "Bob")
        for d in dirs:
            self.addCleanup(d.cleanup)
        run_ceremony_pair_in_memory(alice, bob, params=PARAMS)
        # One segment each direction was spent on the ceremony test message.
        out_pool = alice.pools[alice.peers[bob.device_id]["out_msg_pool_id"]]
        self.assertEqual(out_pool.cursor_blocks, 1)
        in_pool = alice.pools[alice.peers[bob.device_id]["in_msg_pool_id"]]
        self.assertEqual(in_pool.cursor_blocks, 1)


if __name__ == "__main__":
    unittest.main()
