"""Message envelopes: Vernam encryption + Carter–Wegman MAC over pool segments.

An envelope is a JSON object (Framing is handled by transport.py)::

    {"v": 1, "type": "msg"|"renew"|"renew_done",
     "msg_id": "<16 random bytes hex>",
     "pool_id": "<shared pool instance id hex>",
     "sender": "<device id hex>",
     "index": 17,                 # segment index inside the pool
     "block_size": 4096,
     "tag": "<16 bytes hex>",     # one-time MAC over header || ciphertext
     "ct": "<base64 ciphertext, always block_size bytes>"}

Sender side consumes the next pool segment *before* the envelope is sent;
if delivery fails the segment is simply lost (the receiver burns the gap).
Receiver side verifies the MAC with a copy of the segment and only then
burns up to that index.  Replayed indices are rejected, so an old envelope
cannot be re-delivered.
"""

from __future__ import annotations

import base64
import binascii
import json
import os

from .crypto import decode_block, encode_block, mac_tag, mac_verify, xor_bytes
from .errors import AuthenticationError, ProtocolError, ReplayError

ENVELOPE_VERSION = 1
TYPE_MSG = "msg"
TYPE_RENEW = "renew"
TYPE_RENEW_DONE = "renew_done"
TYPE_REVOKE = "revoke"


def _canonical(fields: dict) -> bytes:
    return json.dumps(fields, sort_keys=True, separators=(",", ":")).encode("utf-8")


def encrypt_payload(
    token,
    peer_id: str,
    payload: bytes,
    *,
    kind: str = "msg",
    env_type: str = TYPE_MSG,
    msg_id: bytes | None = None,
) -> dict:
    """Encrypt ``payload`` under this token's outgoing ``kind`` pool for
    ``peer_id``.  Consumes (burns) exactly one pool segment."""
    entry = token.peers[peer_id]
    pool_id = entry[f"out_{kind}_pool_id"]
    pool = token.find_pool(pool_id)
    index, enc_pad, mac_key = pool.consume_next()
    padded = encode_block(payload, pool.block_size)
    ciphertext = xor_bytes(padded, enc_pad)
    header = {
        "v": ENVELOPE_VERSION,
        "type": env_type,
        "msg_id": (msg_id or os.urandom(16)).hex(),
        "pool_id": pool_id,
        "sender": token.device_id,
        "index": index,
        "block_size": pool.block_size,
    }
    tag = mac_tag(mac_key, _canonical(header) + ciphertext)
    envelope = dict(header)
    envelope["tag"] = tag.hex()
    envelope["ct"] = base64.b64encode(ciphertext).decode("ascii")
    return envelope


def decrypt_payload(token, envelope: dict) -> tuple[str, bytes]:
    """Verify and decrypt an envelope.  Returns ``(sender_id, payload)``.

    On MAC success the segment (and any gap before it) is burned.  On MAC
    failure nothing is burned, so a forged envelope cannot desynchronise
    the receiver's pool.
    """
    try:
        env_type = envelope["type"]
        pool_id = envelope["pool_id"]
        sender = envelope["sender"]
        index = int(envelope["index"])
        block_size = int(envelope["block_size"])
        tag_hex = envelope["tag"]
        header = {
            "v": envelope["v"],
            "type": env_type,
            "msg_id": envelope["msg_id"],
            "pool_id": pool_id,
            "sender": sender,
            "index": index,
            "block_size": block_size,
        }
        ciphertext = base64.b64decode(envelope["ct"], validate=True)
        tag = bytes.fromhex(tag_hex)
    except (KeyError, TypeError, ValueError, binascii.Error) as exc:
        raise ProtocolError(f"malformed envelope: {exc}") from exc
    if envelope.get("v") != ENVELOPE_VERSION:
        raise ProtocolError(f"unsupported envelope version {envelope.get('v')!r}")

    pool = token.find_pool(pool_id)
    if pool.direction != "in":
        raise ProtocolError(f"pool {pool_id} is not an incoming pool on this token")
    if pool.peer_id != sender:
        raise ProtocolError("envelope sender does not match pool counterparty")
    if block_size != pool.block_size or len(ciphertext) != pool.block_size:
        raise ProtocolError("block size mismatch")
    if index < pool.cursor_blocks:
        raise ReplayError(
            f"segment {index} already consumed (cursor at {pool.cursor_blocks})"
        )

    enc_pad, mac_key = pool.read_at(index)
    if not mac_verify(mac_key, _canonical(header) + ciphertext, tag):
        raise AuthenticationError("one-time MAC verification failed")

    pool.burn_through(index)
    return sender, decode_block(xor_bytes(ciphertext, enc_pad))
