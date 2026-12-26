"""One-time pad pools: files of pre-shared random bytes, consumed strictly
once, in order, never reused.

Layout rules (see docs/PROTOCOL.md):

* A pool is a sequence of fixed-size *strides*.  One stride is
  ``block_size`` bytes of encryption pad followed by ``MAC_KEY_SIZE`` bytes
  of one-time MAC key, and every message consumes exactly one stride.
* The cursor is persisted (atomically, with fsync) *before* a consumed
  segment is handed out.  A crash can waste a segment but can never cause
  reuse — the catastrophic failure mode of one-time pads.
* Consumed bytes are zeroed both in memory and on disk.  (On flash media
  zeroing is best-effort; see THREAT_MODEL.md.  The load-bearing guarantee
  is the monotonic cursor, not physical erasure.)
* Receiving side: a segment is read, the MAC is verified, and only then is
  everything up to and including that segment burned.  Segments skipped
  because of a lost message are burned as a *gap* and never reused.
* Replaying an old index is rejected.

Pools in this prototype live in a token directory with restrictive
permissions.  A production variant would keep them inside a secure element;
see docs/ARCHITECTURE.md.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import os
import threading
from pathlib import Path

from .crypto import DEFAULT_BLOCK_SIZE, LEN_PREFIX_SIZE, MAC_KEY_SIZE, xor_bytes
from .errors import PoolExhaustedError, ProtocolError, ReplayError

POOL_KINDS = ("msg", "renew")

# On-disk encryption (when a token master key is supplied): the whole pool
# file is wrapped as MAGIC || nonce(16) || HMAC tag(32) || ciphertext,
# where the keystream is HMAC-SHA256(key, pool_id || nonce || counter).
# This protects pool bytes at rest (a copied token directory alone cannot
# be read); anti-rollback against cursor restore is handled separately by
# the external anchor (anchor.py).  Encryption is whole-file per burn —
# simple and safe; pools are sized in megabytes, not gigabytes.
_ENC_MAGIC = b"SCH1"
_ENC_NONCE_LEN = 16
_ENC_TAG_LEN = 32


def _keystream(key: bytes, pool_id: str, nonce: bytes, length: int) -> bytes:
    out = bytearray()
    counter = 0
    while len(out) < length:
        block = hmac.new(
            key,
            b"schat-pool-enc|" + pool_id.encode("utf-8") + b"|" + nonce + counter.to_bytes(8, "big"),
            hashlib.sha256,
        ).digest()
        out += block
        counter += 1
    return bytes(out[:length])


def _encrypt_pool_bytes(key: bytes, pool_id: str, data: bytes) -> bytes:
    nonce = os.urandom(_ENC_NONCE_LEN)
    ct = xor_bytes(data, _keystream(key, pool_id, nonce, len(data)))
    tag = hmac.new(
        key, b"schat-pool-mac|" + pool_id.encode("utf-8") + b"|" + nonce + ct, hashlib.sha256
    ).digest()
    return _ENC_MAGIC + nonce + tag + ct


def _decrypt_pool_bytes(key: bytes, pool_id: str, raw: bytes) -> bytes:
    header_len = len(_ENC_MAGIC) + _ENC_NONCE_LEN + _ENC_TAG_LEN
    if len(raw) < header_len:
        raise ProtocolError(f"pool {pool_id}: encrypted file too short")
    nonce = raw[len(_ENC_MAGIC) : len(_ENC_MAGIC) + _ENC_NONCE_LEN]
    tag = raw[len(_ENC_MAGIC) + _ENC_NONCE_LEN : header_len]
    ct = raw[header_len:]
    expected = hmac.new(
        key, b"schat-pool-mac|" + pool_id.encode("utf-8") + b"|" + nonce + ct, hashlib.sha256
    ).digest()
    if not hmac.compare_digest(tag, expected):
        raise ProtocolError(
            f"pool {pool_id}: decryption MAC failed (wrong master key or tampered pool file)"
        )
    return xor_bytes(ct, _keystream(key, pool_id, nonce, len(ct)))


def pool_file_is_encrypted(path: Path) -> bool:
    try:
        with open(path, "rb") as fh:
            return fh.read(len(_ENC_MAGIC)) == _ENC_MAGIC
    except OSError:
        return False


def stride_for(block_size: int) -> int:
    return block_size + MAC_KEY_SIZE


def pool_layout(block_size: int, msg_blocks: int, renewals: int = 2) -> dict:
    """Compute byte lengths for one pairwise relationship.

    The *message* pool per direction is ``msg_blocks`` strides long.  The
    *renewal reserve* pool per direction is pre-shared stockpile spent by
    later renewals: one renewal transfers both sides' contributions for the
    next message pools (``2 * msg_len`` bytes) encrypted under this reserve.
    Renewal therefore cannot be sustained forever — total pre-shared entropy
    is conserved (see docs/KEY_CEREMONY.md).  ``renewals`` is the number of
    future renewals the reserve can pay for.
    """
    if block_size <= LEN_PREFIX_SIZE + 16:
        raise ValueError("block_size too small")
    if msg_blocks <= 0 or renewals < 0:
        raise ValueError("msg_blocks must be positive, renewals non-negative")
    stride = stride_for(block_size)
    msg_len = msg_blocks * stride
    # Renewal contributions ride in envelopes whose payload is
    # ``tag(1) || chunk`` (see renewal._chunk_envelopes), so a chunk
    # carries ``block_size - LEN_PREFIX_SIZE - 1`` bytes, not
    # ``block_size - LEN_PREFIX_SIZE``.  Sizing the reserve with the
    # larger figure under-provisions it and renewal exhausts the
    # reserve pool mid-transfer.
    capacity = block_size - LEN_PREFIX_SIZE - 1
    transfer_len = 2 * msg_len
    per_renewal_blocks = math.ceil(transfer_len / capacity) + 16  # + hello/done slack
    renew_blocks = per_renewal_blocks * renewals
    return {
        "block_size": block_size,
        "stride": stride,
        "msg_blocks": msg_blocks,
        "msg_len": msg_len,
        "renew_blocks": renew_blocks,
        "renew_len": renew_blocks * stride,
        "renewals": renewals,
        "transfer_len": transfer_len,
        "per_renewal_blocks": per_renewal_blocks,
    }


def ceremony_plan(block_size: int, messages_per_day: int, days: int, *, safety_factor: float = 1.25, renewals: int = 2) -> dict:
    """Suggest ceremony parameters for a given traffic forecast.

    ``messages_per_day`` is per direction per peer.  The suggestion is
    deliberately conservative: add a safety margin so a small burst does
    not exhaust the message pool.
    """
    if messages_per_day <= 0 or days <= 0:
        raise ValueError("messages_per_day and days must be positive")
    if safety_factor <= 0:
        raise ValueError("safety_factor must be positive")
    if renewals < 0:
        raise ValueError("renewals must be non-negative")
    needed = math.ceil(messages_per_day * days * safety_factor)
    return {
        "block_size": block_size,
        "msg_blocks": max(1, needed),
        "renewals": renewals,
        "layout": pool_layout(block_size, max(1, needed), renewals),
    }


def _fsync_dir(path: Path) -> None:
    try:
        fd = os.open(path, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def atomic_write_json(path: Path, obj: dict) -> None:
    tmp = path.with_suffix(path.suffix + ".tmp")
    data = json.dumps(obj, sort_keys=True).encode("utf-8")
    with open(tmp, "wb") as fh:
        fh.write(data)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)
    _fsync_dir(path.parent)


def _wipe_file_range(pool_path: Path, start: int, length: int) -> None:
    if length <= 0:
        return
    with open(pool_path, "r+b") as fh:
        fh.seek(start)
        fh.write(b"\x00" * length)
        fh.flush()
        os.fsync(fh.fileno())


class Pool:
    """One directional one-time pad pool (e.g. Alice -> Bob, kind=msg)."""

    def __init__(self, pool_path: Path, state_path: Path, *, key: bytes | None = None, on_checkpoint=None):
        self._lock = threading.RLock()
        self.pool_path = Path(pool_path)
        self.state_path = Path(state_path)
        self._key = key
        self.on_checkpoint = on_checkpoint  # callable(Pool) invoked after each burn
        self.state: dict = json.loads(self.state_path.read_text("utf-8"))
        self.pool_id: str = self.state["pool_id"]
        self.peer_id: str = self.state["peer_id"]  # the *other* party
        self.direction: str = self.state["direction"]  # "out" | "in" (owner-relative)
        self.kind: str = self.state["kind"]  # "msg" | "renew"
        self.block_size: int = int(self.state["block_size"])
        self.stride: int = stride_for(self.block_size)
        self.total_blocks: int = int(self.state["total_blocks"])
        self.state.setdefault(
            "checkpoint_head",
            hashlib.sha256(f"{self.pool_id}:{self.state['fingerprint']}:0".encode()).hexdigest(),
        )
        raw = self.pool_path.read_bytes()
        if raw.startswith(_ENC_MAGIC):
            if self._key is None:
                raise ProtocolError(
                    f"pool {self.pool_id} is encrypted but no master key was supplied"
                )
            data = _decrypt_pool_bytes(self._key, self.pool_id, raw)
        else:
            data = raw  # legacy plaintext pool (migrates on first burn if key given)
        expected = self.total_blocks * self.stride
        if len(data) != expected:
            raise ProtocolError(
                f"pool {self.pool_id}: file holds {len(data)} bytes, expected {expected}"
            )
        self._data = bytearray(data)

    # -- construction -----------------------------------------------------

    @classmethod
    def create(
        cls,
        directory: Path,
        *,
        pool_id: str,
        peer_id: str,
        direction: str,
        kind: str,
        block_size: int,
        data: bytes,
        key: bytes | None = None,
        on_checkpoint=None,
    ) -> "Pool":
        if direction not in ("in", "out"):
            raise ValueError("direction must be 'in' or 'out'")
        if kind not in POOL_KINDS:
            raise ValueError(f"unknown pool kind {kind!r}")
        stride = stride_for(block_size)
        if len(data) == 0 or len(data) % stride != 0:
            raise ValueError("pool data length must be a positive multiple of stride")
        directory = Path(directory)
        directory.mkdir(parents=True, exist_ok=True)
        pool_path = directory / f"{pool_id}.pool"
        state_path = directory / f"{pool_id}.json"
        # Write the key material first, then the state that references it.
        fingerprint = hashlib.sha256(data).hexdigest()
        blob = _encrypt_pool_bytes(key, pool_id, data) if key is not None else data
        with open(pool_path, "wb") as fh:
            fh.write(blob)
            fh.flush()
            os.fsync(fh.fileno())
        try:
            os.chmod(pool_path, 0o600)
        except OSError:
            pass
        state = {
            "pool_id": pool_id,
            "peer_id": peer_id,
            "direction": direction,
            "kind": kind,
            "block_size": block_size,
            "total_blocks": len(data) // stride,
            "cursor_blocks": 0,
            "fingerprint": fingerprint,
            "checkpoint_head": hashlib.sha256(
                f"{pool_id}:{fingerprint}:0".encode()
            ).hexdigest(),
        }
        atomic_write_json(state_path, state)
        return cls(pool_path, state_path, key=key, on_checkpoint=on_checkpoint)

    # -- introspection ----------------------------------------------------

    @property
    def cursor_blocks(self) -> int:
        return int(self.state["cursor_blocks"])

    @property
    def remaining_blocks(self) -> int:
        return self.total_blocks - self.cursor_blocks

    @property
    def fingerprint(self) -> str:
        return str(self.state["fingerprint"])

    def status(self) -> dict:
        return {
            "pool_id": self.pool_id,
            "peer_id": self.peer_id,
            "direction": self.direction,
            "kind": self.kind,
            "block_size": self.block_size,
            "total_blocks": self.total_blocks,
            "used_blocks": self.cursor_blocks,
            "remaining_blocks": self.remaining_blocks,
            "fingerprint": self.fingerprint[:16],
        }

    # -- consumption ------------------------------------------------------

    @property
    def checkpoint_head(self) -> str:
        return str(self.state.get("checkpoint_head", ""))

    def checkpoint(self) -> dict:
        """Monotonic checkpoint of this pool: cursor + hash-chain head."""
        return {
            "pool_id": self.pool_id,
            "cursor": self.cursor_blocks,
            "head": self.checkpoint_head,
            "fingerprint": self.fingerprint,
        }

    def _emit_checkpoint(self) -> None:
        if self.on_checkpoint is not None:
            self.on_checkpoint(self)

    def _persist_cursor(self) -> None:
        prev = str(self.state.get("checkpoint_head", ""))
        self.state["checkpoint_head"] = hashlib.sha256(
            f"{prev}:{self.pool_id}:{self.state['cursor_blocks']}:{self.fingerprint}".encode()
        ).hexdigest()
        atomic_write_json(self.state_path, self.state)

    def _persist_pool_file(self) -> None:
        """Rewrite the on-disk pool file (encrypted if a key is set)."""
        if self._key is None:
            return
        blob = _encrypt_pool_bytes(self._key, self.pool_id, bytes(self._data))
        tmp = self.pool_path.parent / (self.pool_path.name + ".tmp")
        with open(tmp, "wb") as fh:
            fh.write(blob)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, self.pool_path)
        _fsync_dir(self.pool_path.parent)

    def _zero_range_locked(self, start_block: int, end_block_exclusive: int) -> None:
        a = start_block * self.stride
        b = end_block_exclusive * self.stride
        self._data[a:b] = b"\x00" * (b - a)
        if self._key is not None:
            self._persist_pool_file()
        else:
            _wipe_file_range(self.pool_path, a, b - a)

    def consume_next(self) -> tuple[int, bytes, bytes]:
        """Burn and return the next ``(index, encryption_pad, mac_key)``.

        The cursor is persisted before the segment bytes are returned to the
        caller, so a crash wastes the segment instead of reusing it.
        """
        with self._lock:
            index = self.cursor_blocks
            if index >= self.total_blocks:
                raise PoolExhaustedError(f"pool {self.pool_id} is exhausted")
            a = index * self.stride
            enc_pad = bytes(self._data[a : a + self.block_size])
            mac_key = bytes(
                self._data[a + self.block_size : a + self.stride]
            )
            self.state["cursor_blocks"] = index + 1
            self._persist_cursor()
            self._zero_range_locked(index, index + 1)
            self._emit_checkpoint()
            return index, enc_pad, mac_key

    def read_at(self, index: int) -> tuple[bytes, bytes]:
        """Copy the pad/MAC key at ``index`` without burning it yet."""
        with self._lock:
            if index < self.cursor_blocks:
                raise ReplayError(
                    f"pool {self.pool_id}: segment {index} already consumed "
                    f"(cursor at {self.cursor_blocks})"
                )
            if index >= self.total_blocks:
                raise ProtocolError(f"pool {self.pool_id}: segment {index} out of range")
            a = index * self.stride
            return (
                bytes(self._data[a : a + self.block_size]),
                bytes(self._data[a + self.block_size : a + self.stride]),
            )

    def burn_through(self, index: int) -> None:
        """Burn every segment up to and including ``index`` (gap burn)."""
        with self._lock:
            if index < self.cursor_blocks:
                raise ReplayError(
                    f"pool {self.pool_id}: segment {index} already consumed"
                )
            if index >= self.total_blocks:
                raise ProtocolError(f"pool {self.pool_id}: segment {index} out of range")
            start = self.cursor_blocks
            self.state["cursor_blocks"] = index + 1
            self._persist_cursor()
            self._zero_range_locked(start, index + 1)
            self._emit_checkpoint()

    # -- destruction ------------------------------------------------------

    def revoke_and_delete(self) -> None:
        """Zero the whole pool file and remove pool + state."""
        with self._lock:
            self._data = bytearray(len(self._data))
            try:
                if self._key is not None:
                    self._persist_pool_file()
                else:
                    _wipe_file_range(self.pool_path, 0, self.total_blocks * self.stride)
            except OSError:
                pass
            for path in (self.pool_path, self.state_path):
                try:
                    path.unlink()
                except OSError:
                    pass
