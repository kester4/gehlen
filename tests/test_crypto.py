import unittest

from schat.crypto import (
    decode_block,
    encode_block,
    mac_tag,
    mac_verify,
    xor_bytes,
)


class TestXor(unittest.TestCase):
    def test_roundtrip(self):
        key = bytes(range(32))
        msg = b"the quick brown fox jumps over"
        self.assertEqual(xor_bytes(xor_bytes(msg, key[: len(msg)]), key[: len(msg)]), msg)

    def test_length_mismatch_raises(self):
        with self.assertRaises(ValueError):
            xor_bytes(b"a", b"ab")


class TestBlockCodec(unittest.TestCase):
    def test_roundtrip_sizes(self):
        rng = lambda n: b"\xab" * n  # noqa: E731 - deterministic test rng
        for size in (0, 1, 59, 60):
            data = bytes(range(size)) if size else b""
            padded = encode_block(data, 64, rng=rng)
            self.assertEqual(len(padded), 64)
            self.assertEqual(decode_block(padded), data)

    def test_too_large_raises(self):
        with self.assertRaises(ValueError):
            encode_block(b"x" * 61, 64)

    def test_corrupt_length_raises(self):
        padded = bytearray(encode_block(b"hi", 64, rng=lambda n: b"\x00" * n))
        padded[0:4] = (9999).to_bytes(4, "big")
        with self.assertRaises(Exception):
            decode_block(bytes(padded))


class Testmac(unittest.TestCase):
    KEY = bytes(range(32))

    def test_tag_is_16_bytes_and_verifies(self):
        tag = mac_tag(self.KEY, b"hello schat")
        self.assertEqual(len(tag), 16)
        self.assertTrue(mac_verify(self.KEY, b"hello schat", tag))

    def test_tampered_data_fails(self):
        tag = mac_tag(self.KEY, b"hello schat")
        self.assertFalse(mac_verify(self.KEY, b"hello schaT", tag))

    def test_wrong_key_fails(self):
        tag = mac_tag(self.KEY, b"hello schat")
        other = bytes([self.KEY[0] ^ 1]) + self.KEY[1:]
        self.assertFalse(mac_verify(other, b"hello schat", tag))

    def test_different_keys_give_different_tags(self):
        k2 = bytes(range(32, 64))
        self.assertNotEqual(mac_tag(self.KEY, b"m"), mac_tag(k2, b"m"))

    def test_bad_key_length_raises(self):
        with self.assertRaises(ValueError):
            mac_tag(b"short", b"m")


if __name__ == "__main__":
    unittest.main()
