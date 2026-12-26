import math
import tempfile
import unittest
from pathlib import Path

from schat.errors import PoolExhaustedError, ReplayError
from schat.pool import Pool, pool_layout, stride_for

BLOCK = 64
STRIDE = stride_for(BLOCK)


class TestPoolLayout(unittest.TestCase):
    def test_layout_math(self):
        layout = pool_layout(BLOCK, msg_blocks=4, renewals=2)
        self.assertEqual(layout["msg_len"], 4 * STRIDE)
        self.assertEqual(layout["transfer_len"], 2 * layout["msg_len"])
        self.assertGreater(layout["renew_len"], layout["transfer_len"])

    def test_renewal_reserve_covers_chunk_capacity(self):
        # Renewal data chunks carry block_size - 4 (length prefix) - 1
        # (tag byte) bytes (renewal._chunk_envelopes).  The reserve must
        # hold those chunks plus hello/ack slack, or renewal exhausts
        # the reserve pool mid-transfer (reproduced at 64/300).
        for block_size, msg_blocks in [(64, 300), (64, 1000), (128, 1000), (4096, 128)]:
            layout = pool_layout(block_size, msg_blocks=msg_blocks, renewals=1)
            needed = math.ceil(layout["transfer_len"] / (block_size - 5))
            self.assertGreaterEqual(
                layout["per_renewal_blocks"], needed + 1,
                f"{block_size}/{msg_blocks}: reserve {layout['per_renewal_blocks']} < chunks {needed}",
            )


class TestPoolConsumption(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def _make_pool(self, seed: bytes, blocks: int = 4) -> Pool:
        data = (seed * ((blocks * STRIDE) // len(seed) + 1))[: blocks * STRIDE]
        return Pool.create(
            self.dir,
            pool_id="aa" * 16,
            peer_id="bb" * 16,
            direction="out",
            kind="msg",
            block_size=BLOCK,
            data=data,
        )

    def test_consume_advances_and_never_repeats(self):
        pool = self._make_pool(b"A")
        seen = []
        for _ in range(4):
            index, pad, mac_key = pool.consume_next()
            seen.append((index, pad, mac_key))
        self.assertEqual([s[0] for s in seen], [0, 1, 2, 3])
        # All-zero seed makes pads identical, so check indices + exhaustion.
        with self.assertRaises(PoolExhaustedError):
            pool.consume_next()

    def test_cursor_persists_across_reload(self):
        pool = self._make_pool(b"B")
        pool.consume_next()
        pool.consume_next()
        reloaded = Pool(pool.pool_path, pool.state_path)
        self.assertEqual(reloaded.cursor_blocks, 2)
        index, _, _ = reloaded.consume_next()
        self.assertEqual(index, 2)

    def test_consumed_bytes_are_zeroed_on_disk(self):
        pool = self._make_pool(b"C")
        pool.consume_next()
        raw = pool.pool_path.read_bytes()
        self.assertEqual(raw[:STRIDE], b"\x00" * STRIDE)
        self.assertNotEqual(raw[STRIDE : 2 * STRIDE], b"\x00" * STRIDE)

    def test_read_at_rejects_consumed_index(self):
        pool = self._make_pool(b"D")
        pool.consume_next()
        with self.assertRaises(ReplayError):
            pool.read_at(0)

    def test_burn_through_creates_gap(self):
        pool = self._make_pool(b"E")
        pool.burn_through(2)  # burn 0..2 as a lost-message gap
        self.assertEqual(pool.cursor_blocks, 3)
        index, _, _ = pool.consume_next()
        self.assertEqual(index, 3)

    def test_revoke_deletes_files(self):
        pool = self._make_pool(b"F")
        path, state = pool.pool_path, pool.state_path
        pool.revoke_and_delete()
        self.assertFalse(path.exists())
        self.assertFalse(state.exists())


if __name__ == "__main__":
    unittest.main()
