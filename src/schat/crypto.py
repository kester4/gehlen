"""Cryptographic primitives for schat.

Two constructions are used, both operating on *consumable* one-time key
material taken from a pre-shared pool:

1. Confidentiality — the Vernam cipher (one-time pad): ``C = P XOR K`` with a
   truly random pad ``K`` of the same length as the (padded) plaintext.
   Padding to a fixed block size hides the exact plaintext length class.

2. Authentication — a Carter–Wegman one-time MAC built on a polynomial
   universal hash over the Mersenne prime ``2**127 - 1``.  Each message
   consumes a fresh 32-byte MAC key ``(r, s)``; the tag is
   ``H_r(message) + s (mod p)``.  Reusing ``(r, s)`` would destroy
   authenticity, which is exactly why the MAC key is drawn from the same
   single-use pool and burned together with the encryption pad.

Everything else in schat (SHA-256 commitments, SAS codes, fingerprints) is
only used for ceremony logistics and bookkeeping; the confidentiality and
authenticity of message *content* rest solely on the one-time material.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import struct
from typing import Callable

from .errors import ProtocolError

MAC_KEY_SIZE = 32
MAC_TAG_SIZE = 16
LEN_PREFIX_SIZE = 4
DEFAULT_BLOCK_SIZE = 4096

_MERSENNE_P = (1 << 127) - 1

Rng = Callable[[int], bytes]


def xor_bytes(a: bytes, b: bytes) -> bytes:
    """XOR two equal-length byte strings (the Vernam cipher)."""
    if len(a) != len(b):
        raise ValueError("xor_bytes requires equal lengths")
    return bytes(x ^ y for x, y in zip(a, b))


def encode_block(data: bytes, block_size: int, rng: Rng = os.urandom) -> bytes:
    """Encode ``data`` as ``len || data || random padding`` of exactly
    ``block_size`` bytes.  The random padding makes every ciphertext block
    the same size, so length leaks at most the block-size class."""
    capacity = block_size - LEN_PREFIX_SIZE
    if capacity <= 0:
        raise ValueError("block_size too small")
    if len(data) > capacity:
        raise ValueError(
            f"payload of {len(data)} bytes exceeds block capacity {capacity}"
        )
    header = struct.pack(">I", len(data))
    padding = rng(capacity - len(data))
    return header + data + padding


def decode_block(padded: bytes) -> bytes:
    """Inverse of :func:`encode_block`."""
    if len(padded) < LEN_PREFIX_SIZE:
        raise ProtocolError("block shorter than length prefix")
    (length,) = struct.unpack(">I", padded[:LEN_PREFIX_SIZE])
    if length > len(padded) - LEN_PREFIX_SIZE:
        raise ProtocolError("declared payload length exceeds block size")
    return padded[LEN_PREFIX_SIZE : LEN_PREFIX_SIZE + length]


def mac_tag(mac_key: bytes, data: bytes) -> bytes:
    """Carter–Wegman one-time MAC tag (16 bytes) for ``data``.

    ``mac_key`` must be 32 fresh, never-reused bytes: ``r || s``.
    """
    if len(mac_key) != MAC_KEY_SIZE:
        raise ValueError(f"MAC key must be {MAC_KEY_SIZE} bytes")
    r = int.from_bytes(mac_key[:16], "little") % _MERSENNE_P or 1
    s = int.from_bytes(mac_key[16:], "little") % _MERSENNE_P

    # Length-prefixed message, split into 16-byte limbs; evaluate the
    # polynomial sum m_i * r^i modulo p in Horner form.
    msg = len(data).to_bytes(8, "little") + data
    acc = 0
    for off in range(0, len(msg), 16):
        limb = msg[off : off + 16].ljust(16, b"\x00")
        m = int.from_bytes(limb, "little") % _MERSENNE_P
        acc = (acc + m) * r % _MERSENNE_P
    return ((acc + s) % _MERSENNE_P).to_bytes(MAC_TAG_SIZE, "little")


def mac_verify(mac_key: bytes, data: bytes, expected_tag: bytes) -> bool:
    """Constant-time verification of a one-time MAC tag."""
    return hmac.compare_digest(mac_tag(mac_key, data), expected_tag)


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()
